use ark_bls12_381::{Bls12_381, Fq, Fr};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{FftField, Field, PrimeField, QuadExtField};
use ark_poly::{univariate::{DenseOrSparsePolynomial, DensePolynomial}, DenseUVPolynomial, EvaluationDomain, Evaluations, Polynomial, Radix2EvaluationDomain};
use ark_poly_commit::{kzg10::{Commitment, Powers, Randomness, UniversalParams, VerifierKey, KZG10}, PCRandomness};
use ark_std::{rand::RngCore, test_rng, Zero, One};
use ark_test_curves::secp256k1;
use num_bigint::BigUint;

use rayon::prelude::*;
use std::{borrow::Borrow, collections::{BTreeMap, HashMap}, fs::File, io::Read, mem::size_of, ops::{Mul, Neg}, sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}}, time::Instant};

use crate::{benchmark::{AffinePoint, AffineQuadExt, AffineQuadExtPoint, PoAProverJSON, SelectorPoly, TrustSetupParams}, types::{BlsScalarField, UniPoly_381}, utils::{average, batch_open, calculate_hash, convert_to_bigints, linear_combine_polys, skip_leading_zeros_and_convert_to_bigints, BatchCheckProof, HashBox}};

use super::sigma::{SigmaProtocol, SigmaProtocolProof};

#[cfg(test)]
mod test_prover;

#[derive(Clone)]
pub struct PolyCommitProof {
    pub witness: <Bls12_381 as Pairing>::G1Affine,
    rand: BlsScalarField,
    pub committed_eval: <Bls12_381 as Pairing>::G1Affine,
}

impl PolyCommitProof {
    pub fn deep_size() -> usize {
        size_of::<<Bls12_381 as Pairing>::G1Affine>() * 2
    }
}

pub struct AssetsProof {
    pub batch_check_proof: BatchCheckProof<Bls12_381>,
    pub committed_assets: <Bls12_381 as Pairing>::G1Affine,
    pub omega: BlsScalarField,
    pub domain_size: usize,
    pub randomness_bal_poly: Randomness<BlsScalarField, UniPoly_381>,
}

impl AssetsProof {
    pub fn deep_size(&self) -> usize {
        self.batch_check_proof.deep_size()
            + size_of::<<Bls12_381 as Pairing>::G1Affine>()
            + size_of::<Randomness<BlsScalarField, UniPoly_381>>()
    }
}

pub struct Prover<'a> {
    pub sigma: SigmaProtocol,
    pub omega: BlsScalarField,
    pub vk: VerifierKey<Bls12_381>,
    pub pp: UniversalParams<Bls12_381>,
    pub domain_size: usize,
    poly: DensePolynomial<<Bls12_381 as Pairing>::ScalarField>,
    selector: Vec<bool>,
    max_degree: usize,
    randomness: Option<Randomness<BlsScalarField, UniPoly_381>>,
    pub powers: Powers<'a, Bls12_381>,
}

impl Prover<'_> {
    pub fn setup(selector: &Vec<bool>) -> Self {
        let domain_size = selector.len().checked_next_power_of_two().expect("Unsupported domain size");
        let max_degree: usize = domain_size * 2;
        let omega = BlsScalarField::get_root_of_unity(domain_size.try_into().unwrap()).unwrap();
        let domain = Radix2EvaluationDomain::<BlsScalarField>::new(domain_size).unwrap();
        let evals = selector.into_iter().map(| s | Fr::from(*s)).collect();
        let evaluations = Evaluations::from_vec_and_domain(evals, domain);
        let poly = evaluations.interpolate();

        if cfg!(test) {
            let omega = domain.element(1);
            for i in 0..selector.len() {
                let point = omega.pow(&[i as u64]);
                let eval = poly.evaluate(&point);
                assert!(eval.is_zero() || eval.is_one());
            }
        }

        let rng = &mut test_rng();
        let pp = KZG10::<Bls12_381, UniPoly_381>::setup(max_degree, false, rng).unwrap();
        let powers_of_g = pp.powers_of_g[..=max_degree].to_vec();
        let powers_of_gamma_g = (0..=max_degree)
            .map(|i| pp.powers_of_gamma_g[&i])
            .collect();
        let powers: Powers<Bls12_381> = Powers {
            powers_of_g: ark_std::borrow::Cow::Owned(powers_of_g),
            powers_of_gamma_g: ark_std::borrow::Cow::Owned(powers_of_gamma_g),
        };
        let vk = VerifierKey {
            g: pp.powers_of_g[0],
            gamma_g: pp.powers_of_gamma_g[&0],
            h: pp.h,
            beta_h: pp.beta_h,
            prepared_h: pp.prepared_h.clone(),
            prepared_beta_h: pp.prepared_beta_h.clone(),
        };
        let sigma = SigmaProtocol::setup(secp256k1::G1Affine::generator(), vk.g, vk.gamma_g);
        Self {
            sigma,
            omega,
            vk,
            pp,
            domain_size,
            poly,
            selector: selector.to_vec(),
            max_degree,
            randomness: None,
            powers,
        }
    }

    pub fn serialize_to_json(&self) -> PoAProverJSON {
        let pp = self.pp.borrow();
        let powers_of_g: Vec<AffinePoint> = pp.powers_of_g.iter()
        .map(| g | {
            AffinePoint { x: g.x.to_string(), y: g.y.to_string() }
        })
        .collect();
        let powers_of_gamma_g: Vec<AffinePoint> = (0..=self.max_degree)
        .map(|i| {
            let point = pp.powers_of_gamma_g[&i];
            AffinePoint { x: point.x.to_string(), y: point.y.to_string() }
        })
        .collect();
        let h = AffineQuadExtPoint {
            x: AffineQuadExt {
                c0: pp.h.x.c0.to_string(),
                c1: pp.h.x.c1.to_string(),
            },
            y: AffineQuadExt {
                c0: pp.h.y.c0.to_string(),
                c1: pp.h.y.c1.to_string(),
            },
        };
        let beta_h = AffineQuadExtPoint {
            x: AffineQuadExt {
                c0: pp.beta_h.x.c0.to_string(),
                c1: pp.beta_h.x.c1.to_string(),
            },
            y: AffineQuadExt {
                c0: pp.beta_h.y.c0.to_string(),
                c1: pp.beta_h.y.c1.to_string(),
            },
        };
        let randomness = self.randomness.as_ref().unwrap().blinding_polynomial
            .coeffs
            .iter()
            .map(| c | {
                c.to_string()
            })
            .collect();
        PoAProverJSON {
            params: TrustSetupParams {
                powers_of_g,
                powers_of_gamma_g,
                h,
                beta_h,
            },
            selector: SelectorPoly {
                values: self.selector.clone(),
                coeffs: self.poly.coeffs.iter().map(| x | x.to_string()).collect(),
                randomness,
            },
        }
    }

    pub fn deserialize_from_json(file_path: &str) -> Self {
        use std::str::FromStr;

        let mut file = File::open(file_path).unwrap();
        let mut buffer = String::new();
        file.read_to_string(&mut buffer).unwrap();
        let prover_json: PoAProverJSON = serde_json::from_str(&buffer).unwrap();
        let params_json = prover_json.params;
        let powers_of_g: Vec<_> = params_json.powers_of_g.iter()
            .map(| point | {
                let x = Fq::from_str(&point.x).unwrap();
                let y = Fq::from_str(&point.y).unwrap();
                <Bls12_381 as Pairing>::G1Affine::new_unchecked(x, y)
            })
            .collect();
        let powers_of_gamma_g: Vec<_> = params_json.powers_of_gamma_g.iter()
            .map(| point | {
                let x = Fq::from_str(&point.x).unwrap();
                let y = Fq::from_str(&point.y).unwrap();
                <Bls12_381 as Pairing>::G1Affine::new_unchecked(x, y).into_group()
            })
            .collect();
        let powers_of_gamma_g: BTreeMap::<usize, <Bls12_381 as Pairing>::G1Affine> = <Bls12_381 as Pairing>::G1::normalize_batch(&powers_of_gamma_g)
            .into_iter()
            .enumerate()
            .collect();
        let h = {
            let c0 = Fq::from_str(&params_json.h.x.c0).unwrap();
            let c1 = Fq::from_str(&params_json.h.x.c1).unwrap();
            let x = QuadExtField::new(c0, c1);
            let c0 = Fq::from_str(&params_json.h.y.c0).unwrap();
            let c1 = Fq::from_str(&params_json.h.y.c1).unwrap();
            let y = QuadExtField::new(c0, c1);
            <Bls12_381 as Pairing>::G2Affine::new_unchecked(x, y)
        };
        let beta_h = {
            let c0 = Fq::from_str(&params_json.beta_h.x.c0).unwrap();
            let c1 = Fq::from_str(&params_json.beta_h.x.c1).unwrap();
            let x = QuadExtField::new(c0, c1);
            let c0 = Fq::from_str(&params_json.beta_h.y.c0).unwrap();
            let c1 = Fq::from_str(&params_json.beta_h.y.c1).unwrap();
            let y = QuadExtField::new(c0, c1);
            <Bls12_381 as Pairing>::G2Affine::new_unchecked(x, y)
        };
        let pp: UniversalParams<Bls12_381> = UniversalParams {
            powers_of_g,
            powers_of_gamma_g,
            h,
            beta_h,
            neg_powers_of_h: BTreeMap::new(),
            prepared_h: h.into(),
            prepared_beta_h: beta_h.into(),
        };
        let vk = VerifierKey {
            g: pp.powers_of_g[0],
            gamma_g: pp.powers_of_gamma_g[&0],
            h: pp.h,
            beta_h: pp.beta_h,
            prepared_h: pp.prepared_h.clone(),
            prepared_beta_h: pp.prepared_beta_h.clone(),
        };
        let sigma = SigmaProtocol::setup(secp256k1::G1Affine::generator(), vk.g, vk.gamma_g);
        let coeffs: Vec<BlsScalarField> = prover_json.selector.coeffs.iter()
            .map(| c | {
                BlsScalarField::from_str(c).unwrap()
            })
            .collect();
        let poly = UniPoly_381::from_coefficients_vec(coeffs);
        let domain_size = prover_json.selector.values.len().checked_next_power_of_two().expect("Unsupported domain size");
        let omega = BlsScalarField::get_root_of_unity(domain_size.try_into().unwrap()).unwrap();
        let max_degree: usize = domain_size * 2;
        let coeffs: Vec<_> = prover_json.selector.randomness
            .iter()
            .map(| c | {
                BlsScalarField::from_str(c).unwrap()
            })
            .collect();
        let blinding_poly = UniPoly_381::from_coefficients_vec(coeffs);
        let mut randomness = Randomness::empty();
        randomness.blinding_polynomial = blinding_poly;
        let powers_of_g = pp.powers_of_g[..=max_degree].to_vec();
        let powers_of_gamma_g = (0..=max_degree)
            .map(|i| pp.powers_of_gamma_g[&i])
            .collect();
        let powers: Powers<Bls12_381> = Powers {
            powers_of_g: ark_std::borrow::Cow::Owned(powers_of_g),
            powers_of_gamma_g: ark_std::borrow::Cow::Owned(powers_of_gamma_g),
        };
        Self {
            sigma,
            omega,
            vk,
            pp,
            domain_size,
            poly,
            selector: prover_json.selector.values,
            max_degree,
            randomness: Some(randomness),
            powers,
        }
    }

    pub fn commit_to_selector(&mut self) -> (Commitment<Bls12_381>, Randomness<BlsScalarField, UniPoly_381>) {
        let powers = &self.powers;

        let rng = &mut test_rng();
        let (cm, rand) = KZG10::<Bls12_381, UniPoly_381>::commit(&powers, &self.poly, Some(self.poly.degree()), Some(rng)).unwrap();
        self.randomness = Some(rand.clone());
        (cm, rand)
    }

    pub fn commit<R: RngCore>(&self, poly: &DensePolynomial<BlsScalarField>, rng: &mut R) -> (Commitment<Bls12_381>, Randomness<BlsScalarField, UniPoly_381>) {
        let max_degree = self.max_degree;
        let powers_of_g = self.pp.powers_of_g[..=max_degree].to_vec();
        let powers_of_gamma_g = (0..=max_degree)
            .map(|i| self.pp.powers_of_gamma_g[&i])
            .collect();
        let powers: Powers<Bls12_381> = Powers {
            powers_of_g: ark_std::borrow::Cow::Owned(powers_of_g),
            powers_of_gamma_g: ark_std::borrow::Cow::Owned(powers_of_gamma_g),
        };

        KZG10::<Bls12_381, UniPoly_381>::commit(&powers, &poly, Some(poly.degree()), Some(rng)).unwrap()
    }

    pub fn open_selector(&self, point: BlsScalarField, randomness: &Randomness<BlsScalarField, UniPoly_381>) -> PolyCommitProof {
        self.open(&self.poly, point, randomness)
    }

    pub fn open(&self, poly: &UniPoly_381, point: BlsScalarField, randomness: &Randomness<BlsScalarField, UniPoly_381>) -> PolyCommitProof {
        let powers = &self.powers;

        let (witness_polynomial, random) = KZG10::<Bls12_381, UniPoly_381>::compute_witness_polynomial(poly, point, randomness).unwrap();
        let (num_leading_zeros, witness_coeffs) = skip_leading_zeros_and_convert_to_bigints(&witness_polynomial);

        let mut w = <Bls12_381 as Pairing>::G1::msm_bigint(
            &powers.powers_of_g[num_leading_zeros..],
            &witness_coeffs,
        );

        let blinding_p = &randomness.blinding_polynomial;
        let blinding_evaluation = blinding_p.evaluate(&point);

        let random_witness_coeffs = convert_to_bigints(&random.unwrap().coeffs());
        w += &<<Bls12_381 as Pairing>::G1 as VariableBaseMSM>::msm_bigint(
            &powers.powers_of_gamma_g,
            &random_witness_coeffs,
        );

        let eval = poly.evaluate(&point);
        let committed_eval = self.sigma.gb.mul(eval) + self.sigma.hb.mul(blinding_evaluation);

        PolyCommitProof {
            witness: w.into_affine(),
            rand: blinding_evaluation,
            committed_eval: committed_eval.into_affine(),
        }
    }

    pub fn lagrange_open(&self, point: BlsScalarField, lag_comms: &Vec<Commitment<Bls12_381>>, evals: &[BlsScalarField], rand_comms: &Commitment<Bls12_381>, randomness: &Randomness<BlsScalarField, UniPoly_381>) -> PolyCommitProof {
        let bigints = convert_to_bigints(evals);
        let affines = lag_comms.iter().map(|c| c.0).collect::<Vec<_>>();
        let mut w = <Bls12_381 as Pairing>::G1::msm_bigint(&affines, &bigints);

        let blinding_p = &randomness.blinding_polynomial;
        let blinding_evaluation = blinding_p.evaluate(&point);

        w += rand_comms.0;

        let eval = self.poly.evaluate(&point);
        let committed_eval = self.sigma.gb.mul(eval) + self.sigma.hb.mul(&blinding_evaluation);

        PolyCommitProof {
            witness: w.into_affine(),
            rand: blinding_evaluation,
            committed_eval: committed_eval.into_affine(),
        }
    }

    pub fn concurrent_open<'a>(
        powers: Arc<&'a Mutex<Powers<'a, Bls12_381>>>, 
        poly: &Arc<UniPoly_381>, 
        sigma: &Arc<Mutex<SigmaProtocol>>, 
        point: BlsScalarField, 
        randomness: &Arc<Randomness<BlsScalarField, UniPoly_381>>,
    ) -> PolyCommitProof {
        let (witness_polynomial, random) = KZG10::<Bls12_381, UniPoly_381>::compute_witness_polynomial(poly, point, randomness).unwrap();
        let (num_leading_zeros, witness_coeffs) = skip_leading_zeros_and_convert_to_bigints(&witness_polynomial);

        let powers = powers.lock().unwrap();
        let mut w = <Bls12_381 as Pairing>::G1::msm_bigint(
            &powers.powers_of_g[num_leading_zeros..],
            &witness_coeffs,
        );

        let blinding_p = &randomness.blinding_polynomial;
        let blinding_evaluation = blinding_p.evaluate(&point);

        let random_witness_coeffs = convert_to_bigints(&random.unwrap().coeffs());
        w += &<<Bls12_381 as Pairing>::G1 as VariableBaseMSM>::msm_bigint(
            &powers.powers_of_gamma_g,
            &random_witness_coeffs,
        );

        drop(powers);

        let eval = poly.evaluate(&point);
        let sigma = sigma.lock().unwrap();
        let committed_eval = sigma.gb.mul(eval) + sigma.hb.mul(blinding_evaluation);
        drop(sigma);

        PolyCommitProof {
            witness: w.into_affine(),
            rand: blinding_evaluation,
            committed_eval: committed_eval.into_affine(),
        }
    }

    pub fn generate_proof(&mut self, pks: &Vec<secp256k1::G1Affine>, sks: &Vec<BigUint>) -> Vec<(Commitment<Bls12_381>, PolyCommitProof, SigmaProtocolProof, usize)> {
        let (cm, randomness) = self.commit_to_selector();
        let omega = &self.omega;
        let selector = &self.selector;
        let mut proofs = Vec::<(Commitment<Bls12_381>, PolyCommitProof, SigmaProtocolProof, usize)>::new();
        let mut times = Vec::<u128>::new();
        for i in 0..selector.len() {
            let now = Instant::now();
            println!("Generate proof {}", i);
            let s = selector[i];
            let pk = pks[i];
            let sk = &sks[i];
            let point = omega.pow(&[i as u64]);
            let pc_proof = self.open(&self.poly, point, &randomness);
            let sigma_proof = self.sigma.generate_proof(pk, pc_proof.rand.into_bigint().into(), s, sk.clone());
            let elapsed = now.elapsed().as_micros();
            println!("Proof {} is generated: {}", i, elapsed);
            times.push(elapsed);
            proofs.push((cm, pc_proof, sigma_proof, i))
        }
        println!("average time: {}", average(&times));
        proofs
    }

    pub fn concurrent_generate_proof(&mut self, pks: &Vec<secp256k1::G1Affine>, sks: &Vec<BigUint>) -> Vec<(Commitment<Bls12_381>, PolyCommitProof, SigmaProtocolProof, usize)> {
        let (cm, randomness) = self.commit_to_selector();
        let omega = self.omega.clone();
        let selector = self.selector.clone();
        let now = Instant::now();
        println!("Start generating the sigma proofs");

        let sigma = Arc::new(Mutex::new(self.sigma.clone()));
        let randomness = Arc::new(randomness);
        let self_ref = &*self;

        let proofs: Vec<_> = (0..selector.len())
            .into_par_iter()
            .map(|i| {
                let sel = selector[i];
                let pk = pks[i];
                let sk = sks[i].clone();
                let point = omega.pow(&[i as u64]);

                let pc_proof = self_ref.open(&self_ref.poly, point, &randomness);
                let sigma_proof = sigma.lock().unwrap().generate_proof(pk, pc_proof.rand.into_bigint().into(), sel, sk);
                println!("Sigma proof {} is generated", i);
                (cm.clone(), pc_proof, sigma_proof, i)
            })
            .collect();

        let elapsed = now.elapsed();
        println!("The sigma proofs are generated: {:.2?}", elapsed);
        proofs
    }

    pub fn lagrange_generate_proof(
        &mut self,
        pks: &Vec<secp256k1::G1Affine>,
        sks: &Vec<BigUint>,
        lag_comms: &Vec<Commitment<Bls12_381>>,
        inverses: HashMap<usize, BlsScalarField>,
    ) -> Vec<(Commitment<Bls12_381>, PolyCommitProof, SigmaProtocolProof, usize)> {
        let (cm, randomness) = self.commit_to_selector();
        let omega = self.omega.clone();
        let selector = self.selector.clone();
        let now = Instant::now();
        println!("Start generating the sigma proofs");

        let sigma = Arc::new(Mutex::new(self.sigma.clone()));
        // let randomness = Arc::new(randomness);
        let self_ref = &*self;

        println!("Preparing the derivative of the selector polynomial and its evaluations...");
        let now = Instant::now();
        let mut derivative_s = vec![];
        for (i, coeff) in self.poly.coeffs.iter().skip(1).enumerate() {
            let multiplier = BlsScalarField::from((i + 1) as u64);
            let new_coeff = coeff.mul(&multiplier);
            derivative_s.push(new_coeff);
        }
        let d_s = DensePolynomial::from_coefficients_vec(derivative_s.clone());
        let q_domain_size = self.domain_size - 1;
        let s_evals = self.poly.coeffs.iter().cloned().collect::<Vec<_>>();
        let domain = Radix2EvaluationDomain::<BlsScalarField>::new(self.domain_size).unwrap();
        let s_evals = domain.fft(&s_evals);
        println!("The derivative of the selector polynomial and its evaluations are prepared: {:.2?}", now.elapsed());

        let now = Instant::now();
        println!("preparing lagrange blinding polynomial...");
        let random = &randomness.blinding_polynomial;
        let random_witness_coeffs = convert_to_bigints(&random.coeffs());
        let rand_comms_proj = <<Bls12_381 as Pairing>::G1 as VariableBaseMSM>::msm_bigint(
            &self.powers.powers_of_gamma_g,
            &random_witness_coeffs,
        );
        let rand_comms = Commitment(rand_comms_proj.into_affine());
        println!("lagrange blinding polynomial prepared: {:.2?}", now.elapsed());

        println!("Start generating the sigma proofs with lagrange opening...");

        let q_evals_cost = AtomicU64::new(0);
        let pc_proof_cost = AtomicU64::new(0);
        let sigma_proof_cost = AtomicU64::new(0);

        let proofs: Vec<_> = (0..selector.len())
            .into_par_iter()
            .map(|i| {
                let sel = selector[i];
                let pk = pks[i];
                let sk = sks[i].clone();
                let point = omega.pow(&[i as u64]);

                let now = Instant::now();
                let mut q_evals = vec![];
                for j in 0..q_domain_size {
                    if i == j {
                        let term = d_s.evaluate(&point);
                        q_evals.push(term);
                        continue;
                    }
                    let numerator = s_evals[j] - s_evals[i];
                    let inv = inverses.get(&(j - i)).cloned().unwrap();
                    let term = numerator * inv;
                    q_evals.push(term);
                }
                let elapsed = now.elapsed().as_micros() as u64;
                q_evals_cost.fetch_add(elapsed, Ordering::Relaxed);

                let now = Instant::now();
                let pc_proof = self_ref.lagrange_open(point, lag_comms, &q_evals, &rand_comms, &randomness);
                drop(q_evals);
                let elapsed = now.elapsed().as_micros() as u64;
                pc_proof_cost.fetch_add(elapsed, Ordering::Relaxed);
                let now = Instant::now();
                let sigma_proof = sigma.lock().unwrap().generate_proof(pk, pc_proof.rand.into_bigint().into(), sel, sk);
                let elapsed = now.elapsed().as_micros() as u64;
                sigma_proof_cost.fetch_add(elapsed, Ordering::Relaxed);
                // println!("Sigma proof {} is generated", i);
                (cm.clone(), pc_proof, sigma_proof, i)
            })
            .collect();

        println!("q_evals time: {}ms", q_evals_cost.load(Ordering::Relaxed) as f64 / 1000.0);
        println!("pc_proof time: {}ms", pc_proof_cost.load(Ordering::Relaxed) as f64 / 1000.0);
        println!("sigma_proof time: {}ms", sigma_proof_cost.load(Ordering::Relaxed) as f64 / 1000.0);

        let elapsed = now.elapsed();
        println!("The sigma proofs are generated: {:.2?}", elapsed);
        proofs
    }

    pub fn construct_accumulator(&self, bal_poly: &DensePolynomial<BlsScalarField>, domain: Radix2EvaluationDomain<BlsScalarField>) -> UniPoly_381 {
        let bal_poly_degree = &bal_poly.degree();
        let degree = self.poly.degree();
        assert_eq!(*bal_poly_degree, degree);
        let balances = bal_poly.clone().evaluate_over_domain(domain).evals;
        let mut accum_evals = vec![BlsScalarField::zero(); self.selector.len()];
        let upper_bound = self.selector.len() - 1;
        accum_evals[upper_bound] = match self.selector[upper_bound] {
            true => balances[upper_bound],
            false => BlsScalarField::zero(),
        };
        for i in (0..upper_bound).rev() {
            let s = self.selector[i];
            let bal = balances[i];
            match s {
                true => {
                    accum_evals[i] = accum_evals[i + 1] + bal
                }
                false => {
                    accum_evals[i] = accum_evals[i + 1]
                }
            }
        }

        Evaluations::from_vec_and_domain(accum_evals, domain).interpolate()
    }

    pub fn compute_w1_w2(&self, accum_poly: &UniPoly_381, bal_poly: &UniPoly_381, domain: Radix2EvaluationDomain<BlsScalarField>) -> (UniPoly_381, UniPoly_381) {
        let mut accum_evals = accum_poly.clone().evaluate_over_domain(domain).evals;
        accum_evals.rotate_left(1);
        let accum_plus_one = Evaluations::from_vec_and_domain(accum_evals, domain).interpolate();
        let selector_times_bal = &self.poly * bal_poly;

        let mut w_1 = accum_poly - &accum_plus_one;
        w_1 -= &selector_times_bal;
        let last = self.omega.pow(&[(self.domain_size - 1) as u64]);
        let x_minus_last_omega = DensePolynomial::<BlsScalarField>::from_coefficients_vec(vec![-last, BlsScalarField::one()]);
        w_1 = &w_1 * &x_minus_last_omega;

        let mut w_2 = accum_poly - &selector_times_bal;
        let zed = DenseOrSparsePolynomial::from(domain.vanishing_polynomial());
        let (quotient, remainder) = zed.divide_with_q_and_r(&DenseOrSparsePolynomial::from(x_minus_last_omega)).unwrap();
        assert!(remainder.is_zero());
        w_2 = &w_2 * &quotient;

        (w_1, w_2)
    }

    // return Randomness only for DEBUG to verify the correctness of assets
    pub fn prove_accumulator(&self, bal_poly: &DensePolynomial<BlsScalarField>, gamma: BlsScalarField, cm_selector: &Commitment<Bls12_381>) -> (AssetsProof, Randomness<BlsScalarField, UniPoly_381>) {
        let domain = Radix2EvaluationDomain::<BlsScalarField>::new(self.selector.len()).unwrap();
        let accum_poly = self.construct_accumulator(bal_poly, domain);
        let rng = &mut test_rng();
        let (cm_accum, random_accum) = self.commit(&accum_poly, rng);
        let (cm_bal, random_bal) = self.commit(&bal_poly, rng);
        let random_selector = self.randomness.as_ref().unwrap();

        let (w_1, w_2) = self.compute_w1_w2(&accum_poly, bal_poly, domain);
        let w = linear_combine_polys::<Bls12_381>(&vec![w_1, w_2], gamma);

        let zed = DenseOrSparsePolynomial::from(domain.vanishing_polynomial());
        let (quotient, remainder) = DenseOrSparsePolynomial::from(w).divide_with_q_and_r(&zed).unwrap();
        assert!(remainder.is_zero());
        let (cm_q, random_q) = self.commit(&quotient, rng);

        let challenge = calculate_hash(&vec![
            HashBox::Bls(cm_accum.0.into_group()), 
            HashBox::Bls(cm_bal.0.into_group()),
            HashBox::Bls(cm_selector.0.into_group()),
            HashBox::Bls(cm_q.0.into_group()),
        ]);
        let challenge_point = BlsScalarField::from(challenge);

        let powers = self.powers.clone();
        let (h_1, open_evals_1, gamma_1) = batch_open(
            &powers, 
            &vec![&accum_poly, bal_poly, &self.poly, &quotient], 
            &vec![&random_accum, &random_bal, &random_selector, &random_q], 
            challenge_point, 
            false, 
            rng
        );

        let (h_2, open_evals_2, gamma_2) = batch_open(
            &powers, 
            &vec![&accum_poly], 
            &vec![&random_accum], 
            challenge_point * self.omega, 
            false, 
            rng
        );
        let (h_3, open_evals_3, gamma_3) = batch_open(
            &powers, 
            &vec![&accum_poly], 
            &vec![&random_accum], 
            BlsScalarField::one(), 
            true, 
            rng
        );
        (AssetsProof {
            batch_check_proof: BatchCheckProof { 
                commitments: vec![
                    vec![cm_accum, cm_bal, *cm_selector, cm_q],
                    vec![cm_accum],
                    vec![cm_accum],
                ], 
                witnesses: vec![
                    h_1,
                    h_2,
                    h_3,
                ], 
                points: vec![
                    challenge_point,
                    challenge_point * self.omega,
                    BlsScalarField::one(),
                ], 
                open_evals: vec![
                    open_evals_1,
                    open_evals_2,
                    open_evals_3.clone(),
                ], 
                gammas: vec![
                    gamma_1,
                    gamma_2,
                    gamma_3,
                ],
            },
            committed_assets: open_evals_3[0].borrow().into_committed_value(),
            omega: self.omega,
            domain_size: self.domain_size,
            randomness_bal_poly: random_bal,
        },
        random_accum)
    }

    pub fn prove_balance_poly(
        &self, 
        bal_poly: &DensePolynomial<BlsScalarField>, 
        randomness: &Randomness<BlsScalarField, UniPoly_381>, 
        num_of_keys: usize
    ) -> Vec<PolyCommitProof> {
        let proofs: Vec<PolyCommitProof> = (0..num_of_keys).into_iter()
            .map(| i | {
                let point = self.omega.pow(&[i as u64]);
                self.open(bal_poly, point, randomness)
            })
            .collect();
        proofs
    }
}

// Lagrange based approach
impl Prover<'_> {
    pub fn prepare_selector_quotient_evals(&self, inverses: Vec<Vec<BlsScalarField>>) -> Vec<Vec<BlsScalarField>> {
        let domain_size = self.domain_size;
        let domain = Radix2EvaluationDomain::<BlsScalarField>::new(domain_size).unwrap();
        let elements = domain.elements().collect::<Vec<BlsScalarField>>();
        let s_evals = self.poly.coeffs.iter().cloned().collect::<Vec<_>>();
        let s_evals = domain.fft(&s_evals);
        assert_eq!(self.selector.len(), elements.len());

        let mut derivative_s = vec![];
        for (i, coeff) in self.poly.coeffs.iter().skip(1).enumerate() {
            let multiplier = BlsScalarField::from((i + 1) as u64);
            let new_coeff = coeff.mul(&multiplier);
            derivative_s.push(new_coeff);
        }
        let d_s = DensePolynomial::from_coefficients_vec(derivative_s.clone());
        let q_domain_size = domain_size - 1;

        let omega = self.omega;

        let evals = (0..self.selector.len()).into_par_iter()
            .map(| i | {
                let omega_i = omega.pow(&[i as u64]);
                let mut evals = vec![];
                for j in 0..q_domain_size {
                    if i == j {
                        let term = d_s.evaluate(&omega_i);
                        evals.push(term);
                        continue;
                    }
                    let numerator = s_evals[j] - s_evals[i];
                    let term = numerator * inverses[i][j];
                    evals.push(term);
                }
                evals
            })
            .collect::<Vec<Vec<BlsScalarField>>>();
        evals
    }
}
