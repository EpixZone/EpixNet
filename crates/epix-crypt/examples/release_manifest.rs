//! Sign or verify an exact set of final release assets. Verification always
//! takes its tag, revision, classical address and ML-DSA pin from the caller.
use epix_crypt::hybrid;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

const CONTEXT: &str = "EpixNet-Release-v1";
const MANIFEST_LIMIT: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Asset {
    bytes: u64,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    project: String,
    tag: String,
    revision: String,
    signer: String,
    ml_dsa_65: String,
    assets: BTreeMap<String, Asset>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    manifest: Manifest,
    secp256k1: String,
    signature: String,
}

fn hash_asset(path: &Path) -> Result<Asset, String> {
    let mut hash = Sha256::new();
    let mut input = File::open(path).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65536];
    let mut bytes = 0u64;
    loop {
        let n = input.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        hash.update(&buf[..n]);
    }
    if bytes == 0 {
        return Err("Empty release asset".into());
    }
    Ok(Asset {
        bytes,
        sha256: hex::encode(hash.finalize()),
    })
}

fn inventory(paths: &[String]) -> Result<BTreeMap<String, Asset>, String> {
    if paths.is_empty() {
        return Err("No release assets supplied".into());
    }
    let mut assets = BTreeMap::new();
    for path in paths {
        let path = Path::new(path);
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Invalid asset name")?;
        if !path.is_file()
            || path.is_symlink()
            || name.chars().any(char::is_control)
            || assets.contains_key(name)
        {
            return Err(format!("Invalid or duplicate release asset {name}"));
        }
        assets.insert(name.to_string(), hash_asset(path)?);
    }
    Ok(assets)
}

impl Manifest {
    fn payload(&self) -> Result<String, String> {
        let json = serde_json::to_string(self).map_err(|e| e.to_string())?;
        Ok(format!("{CONTEXT}\n{json}"))
    }
    fn sign(self, key: &str, seed: &[u8; 32]) -> Result<Signed, String> {
        let message = self.payload()?;
        Ok(Signed {
            manifest: self,
            secp256k1: epix_crypt::sign_keccak(&message, key)?,
            signature: hybrid::sign_detached(seed, CONTEXT, message.as_bytes())?,
        })
    }
}

impl Signed {
    fn verify(
        &self,
        tag: &str,
        revision: &str,
        signer: &str,
        pin: &str,
        assets: &BTreeMap<String, Asset>,
    ) -> Result<(), String> {
        let m = &self.manifest;
        if m.version != 1
            || m.project != "EpixZone/EpixNet"
            || m.tag != tag
            || m.revision != revision
            || m.signer != signer
            || hybrid::fingerprint(&m.ml_dsa_65).as_deref() != Some(pin)
            || &m.assets != assets
        {
            return Err("Release identity, revision, pin or asset mismatch".into());
        }
        let message = m.payload()?;
        if !epix_crypt::is_canonical_recoverable_signature(&self.secp256k1)
            || !epix_crypt::verify_keccak(&message, signer, &self.secp256k1)
            || !hybrid::verify_detached(&m.ml_dsa_65, CONTEXT, message.as_bytes(), &self.signature)
        {
            return Err("Release signature verification failed".into());
        }
        Ok(())
    }
}

fn read_signed(path: &str) -> Result<Signed, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.len() > MANIFEST_LIMIT {
        return Err("Oversized release manifest".into());
    }
    serde_json::from_reader(file.take(MANIFEST_LIMIT)).map_err(|e| e.to_string())
}

type Credentials = (Zeroizing<String>, Zeroizing<[u8; 32]>);

fn validate_keys(key: &str, seed: &[u8; 32]) -> Result<(), String> {
    let mut secret = Zeroizing::new([0u8; 32]);
    if key.len() == 64 {
        hex::decode_to_slice(key, secret.as_mut()).map_err(|_| "Invalid release key")?;
    } else {
        *secret = epix_crypt::wif_to_private(key).map_err(|_| "Invalid release WIF")?;
    }
    if *seed == [0; 32]
        || *secret == *seed
        || k256::ecdsa::SigningKey::from_slice(secret.as_ref()).is_err()
    {
        return Err("Provide valid independent release credentials".into());
    }
    Ok(())
}

fn secrets() -> Result<Credentials, String> {
    let key =
        Zeroizing::new(env::var("EPIX_RELEASE_PRIVATE_KEY").map_err(|_| "Missing release key")?);
    let input =
        Zeroizing::new(env::var("EPIX_RELEASE_MLDSA_SEED").map_err(|_| "Missing release seed")?);
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(input.as_bytes(), seed.as_mut())
        .map_err(|_| "Expected a separate 32-byte release seed in hex")?;
    validate_keys(&key, &seed)?;
    Ok((key, seed))
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "pins" {
        let (key, seed) = secrets()?;
        println!(
            "{} {}",
            epix_crypt::privatekey_to_address(&key)?,
            hybrid::fingerprint(&hybrid::public_key(&seed)).ok_or("Invalid key")?
        );
        return Ok(());
    }
    let [action, path, tag, revision, signer, pin, paths @ ..] = args.as_slice() else {
        return Err(
            "Expected sign|verify manifest.json tag revision signer fingerprint files...".into(),
        );
    };
    let assets = inventory(paths)?;
    if action == "sign" {
        let (key, seed) = secrets()?;
        let signed = Manifest {
            version: 1,
            project: "EpixZone/EpixNet".into(),
            tag: tag.clone(),
            revision: revision.clone(),
            signer: epix_crypt::privatekey_to_address(&key)?,
            ml_dsa_65: hybrid::public_key(&seed),
            assets,
        }
        .sign(&key, &seed)?;
        signed.verify(tag, revision, signer, pin, &signed.manifest.assets)?;
        let output = File::create_new(path).map_err(|e| e.to_string())?;
        serde_json::to_writer_pretty(output, &signed).map_err(|e| e.to_string())?;
        return Ok(());
    }
    if action != "verify" {
        return Err("Expected sign or verify".into());
    }
    read_signed(path)?.verify(tag, revision, signer, pin, &assets)?;
    println!("Verified {} assets for {tag} at {revision}", assets.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{inventory, Manifest, Signed};
    use epix_crypt::hybrid;

    #[test]
    fn release_credentials_are_compared_as_bytes() {
        let seed = [0xab; 32];
        for text in [
            hex::encode(seed),
            hex::encode_upper(seed),
            epix_crypt::private_to_wif(&seed),
            "00".repeat(32),
        ] {
            assert!(super::validate_keys(&text, &seed).is_err());
        }
        assert!(super::validate_keys(&epix_crypt::new_private_key(), &seed).is_ok());
    }

    #[test]
    fn release_proof_checks_both_signatures_the_trusted_pins_and_the_complete_inventory() {
        let key = epix_crypt::new_private_key();
        let signer = epix_crypt::privatekey_to_address(&key).unwrap();
        let seed = [49; 32];
        let public = hybrid::public_key(&seed);
        let pin = hybrid::fingerprint(&public).unwrap();
        let paths = vec!["Cargo.toml".to_string(), "src/lib.rs".to_string()];
        let assets = inventory(&paths).unwrap();
        let signed = Manifest {
            version: 1,
            project: "EpixZone/EpixNet".into(),
            tag: "v-test".into(),
            revision: "abc".into(),
            signer: signer.clone(),
            ml_dsa_65: public,
            assets: inventory(&paths).unwrap(),
        }
        .sign(&key, &seed)
        .unwrap();
        let valid = |item: &Signed| item.verify("v-test", "abc", &signer, &pin, &assets).is_ok();
        assert!(valid(&signed));
        assert!(signed
            .verify("v-test", "def", &signer, &pin, &assets)
            .is_err());
        assert!(signed
            .verify("v-test", "abc", &signer, "unknown", &assets)
            .is_err());
        assert!(signed
            .verify(
                "v-test",
                "abc",
                &signer,
                &pin,
                &inventory(&paths[..1]).unwrap()
            )
            .is_err());
        assert!(inventory(&[paths[0].clone(), paths[0].clone()]).is_err());
        let bytes = serde_json::to_vec(&signed).unwrap();
        let mut altered: Signed = serde_json::from_slice(&bytes).unwrap();
        altered.secp256k1.clear();
        assert!(!valid(&altered));
        altered = serde_json::from_slice(&bytes).unwrap();
        altered.signature.clear();
        assert!(!valid(&altered));
    }
}
