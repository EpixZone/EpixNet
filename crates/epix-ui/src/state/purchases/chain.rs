//! Typed, read-only EVM access. Only the operator selects an endpoint.
//! All reads in a pass use the same finalized height.
use super::{Offer, INVALID};
use reqwest::{redirect::Policy, Client, Url};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::time::Duration;

const CODE: &str = "7e8fdbb25aee09c18a84700fe23c68c5c3ebff1a2dc72c56937c4ea727cfed77";
const UNAVAILABLE: &str = "Cannot read the finalized sales contract";
const CONFIG: &str = "Configure the node's sales contract, chain ID and RPC first";
const MISMATCH: &str = "The finalized sale does not match these terms";
const KEY_BYTES: usize = 1216;

pub(super) fn hash(data: &[u8]) -> String {
    hex::encode(Keccak256::digest(data))
}

pub(super) fn address(s: &str) -> Result<String, String> {
    let raw = s.strip_prefix("0x").ok_or(INVALID)?;
    if raw.len() != 40
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
        || raw.bytes().all(|b| b == b'0')
    {
        return Err(INVALID.into());
    }
    Ok(s.to_ascii_lowercase())
}

fn address_word(s: &str) -> String {
    format!("{:0>64}", &s[2..])
}

fn bit(value: &[u8]) -> Result<bool, String> {
    match uint(value)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(UNAVAILABLE.into()),
    }
}

fn uint(value: &[u8]) -> Result<u64, String> {
    if value.len() != 32 || value[..24].iter().any(|n| *n != 0) {
        return Err(UNAVAILABLE.into());
    }
    Ok(u64::from_be_bytes(
        value[24..].try_into().map_err(|_| UNAVAILABLE)?,
    ))
}

pub(super) struct Snapshot {
    pub closed: bool,
    pub count: u64,
}

pub(super) struct Network {
    url: Url,
    client: Client,
    block: String,
    pub contract: String,
    pub chain: String,
}

fn endpoint(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|_| CONFIG)?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(CONFIG.into());
    }
    Ok(url)
}

impl Network {
    pub async fn connect() -> Result<Self, String> {
        let setting = |key| std::env::var(key).map_err(|_| CONFIG);
        let id = setting("EPIX_SALES_CHAIN_ID")?
            .parse::<u64>()
            .map_err(|_| CONFIG)?;
        let mut n = Self {
            url: endpoint(&setting("EPIX_SALES_RPC")?)?,
            client: Client::builder()
                .redirect(Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .map_err(|_| UNAVAILABLE)?,
            chain: format!("0x{id:x}"),
            contract: address(&setting("EPIX_SALES_CONTRACT")?)?,
            block: String::new(),
        };
        if id == 0 || n.rpc("eth_chainId", json!([])).await? != n.chain {
            return Err("Wrong sales network".into());
        }
        let block = n
            .rpc("eth_getBlockByNumber", json!(["finalized", false]))
            .await?;
        let height = block["number"]
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .filter(|n| *n > 0)
            .ok_or(UNAVAILABLE)?;
        n.block = format!("0x{height:x}");
        if hash(&n.bytes("eth_getCode", json!([n.contract, n.block])).await?) != CODE {
            return Err("Unrecognized sales contract code".into());
        }
        Ok(n)
    }
    async fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let mut reply = self
            .client
            .post(self.url.clone())
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|_| UNAVAILABLE)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(|_| UNAVAILABLE)? {
            if bytes.len() + chunk.len() > 256 * 1024 {
                return Err(UNAVAILABLE.into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut output: Value = serde_json::from_slice(&bytes).map_err(|_| UNAVAILABLE)?;
        if output["jsonrpc"] != "2.0"
            || output["id"] != 1
            || output.get("error").is_some()
            || output["result"].is_null()
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(output["result"].take())
    }

    async fn bytes(&self, method: &str, params: Value) -> Result<Vec<u8>, String> {
        let value = self.rpc(method, params).await?;
        let text = value
            .as_str()
            .and_then(|v| v.strip_prefix("0x"))
            .ok_or(UNAVAILABLE)?;
        hex::decode(text).map_err(|_| UNAVAILABLE.into())
    }

    async fn read(&self, data: String) -> Result<Vec<u8>, String> {
        self.bytes(
            "eth_call",
            json!([{"to":self.contract,"data":data}, self.block]),
        )
        .await
    }

    pub async fn status(&self, sale: &Offer) -> Result<Snapshot, String> {
        sale.validate(self)?;
        let value = self.read(format!("0xdec4b4b8{}", &sale.id[2..])).await?;
        sale.snapshot(&value)
    }

    pub async fn paid(&self, sale: &Offer, key: &str) -> Result<bool, String> {
        bit(&self
            .read(format!("0xff139338{}{key}", &sale.id[2..]))
            .await?)
    }

    pub async fn order(&self, sale: &Offer, index: u64) -> Result<Vec<u8>, String> {
        let reply = self
            .read(format!("0xa67aa076{}{:064x}", &sale.id[2..], index))
            .await?;
        if reply.len() != KEY_BYTES + 64
            || uint(&reply[..32])? != 32
            || uint(&reply[32..64])? != KEY_BYTES as u64
        {
            return Err(UNAVAILABLE.into());
        }
        Ok(reply[64..].to_vec())
    }
}

impl Offer {
    fn terms(&self) -> Result<String, String> {
        let price = self.price.parse::<u128>().map_err(|_| INVALID)?;
        if price == 0
            || self.price != price.to_string()
            || address(&self.payout)? != self.payout
            || self.payout == self.contract
        {
            return Err(INVALID.into());
        }
        Ok(format!(
            "{}{}{:064x}{:064x}",
            self.commitment(),
            address_word(&self.payout),
            price,
            u8::from(self.single)
        ))
    }

    pub(super) fn identifier(&self) -> Result<String, String> {
        let wallet = address(&self.seller)?;
        let words = hex::decode(address_word(&wallet) + &self.commitment()).map_err(|_| INVALID)?;
        Ok(format!("0x{}", hash(&words)))
    }

    fn snapshot(&self, bytes: &[u8]) -> Result<Snapshot, String> {
        let terms = address_word(&self.seller) + &self.terms()?;
        if bytes.len() != 224 || hex::encode(&bytes[..160]) != terms {
            return Err(MISMATCH.into());
        }
        let closed = bit(&bytes[160..192])?;
        let count = uint(&bytes[192..])?;
        if self.single && (count > 1 || count == 1 && !closed) {
            return Err(MISMATCH.into());
        }
        Ok(Snapshot { closed, count })
    }

    pub(super) fn create_data(&self) -> Result<String, String> {
        Ok(format!("0xa0104e7f{}", self.terms()?))
    }

    pub(super) fn buy_data(&self, recipient: &[u8]) -> Result<String, String> {
        if recipient.len() != KEY_BYTES {
            return Err(INVALID.into());
        }
        Ok(format!(
            "0x9b6ec0db{}{:064x}{:064x}{}",
            &self.id[2..],
            64,
            KEY_BYTES,
            hex::encode(recipient)
        ))
    }
}

#[cfg(test)]
#[path = "tests/chain.rs"]
mod tests;
