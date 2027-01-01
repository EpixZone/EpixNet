//! The page may read published terms. Only top-level wallet chrome can
//! register a seller permit or request transaction bytes.
use super::{creator, WsCommand, WsSession};
use crate::state::purchases;
use async_trait::async_trait;
use serde_json::{json, Value};

pub(super) enum Purchase {
    Info,
    Prepare,
    Register,
    Sync,
}

pub(super) fn wrapper_only(name: &str) -> bool {
    matches!(
        name,
        "purchasePrepare" | "purchaseRegister" | "purchaseSync"
    )
}

async fn seller(s: &WsSession, p: &Value, site: &str) -> Result<(), String> {
    let proof = &p["proof"];
    let verification = json!({"subject":p["subject"],"proof":proof});
    if !creator::verify(&s.state, &verification).await {
        return Err("Verify the creator before selling this revision".into());
    }
    let selected = match proof["kind"].as_str() {
        Some("wallet") => proof["account"] == p["account"],
        Some("xid") => s
            .state
            .identity_for(site)
            .await
            .is_some_and(|i| proof["author"] == i.auth_address && proof["xid"] == i.xid()),
        _ => false,
    };
    if !selected {
        return Err("Use the wallet or xID that signed this revision".into());
    }
    Ok(())
}

#[async_trait]
impl WsCommand for Purchase {
    fn name(&self) -> &'static str {
        match self {
            Self::Info => "purchaseInfo",
            Self::Prepare => "purchasePrepare",
            Self::Register => "purchaseRegister",
            Self::Sync => "purchaseSync",
        }
    }
    async fn handle(&self, s: &WsSession, p: &Value) -> Result<Value, String> {
        let site = s.address()?;
        if !p.is_object()
            || !s.wrapper
            || s.admin
            || s.trusted
            || s.state.ui_restrict().await
            || s.state.conn_xite(s.id).as_deref() != Some(site)
        {
            return Err("Open the seller's Xite directly on this node".into());
        }
        match self {
            Self::Info => purchases::info(&s.state, site, p).await,
            Self::Sync => {
                purchases::activate(&s.state, site, p["id"].as_str().ok_or("Missing sale ID")?)
                    .await
            }
            _ => {
                if p["action"] == "create" {
                    seller(s, p, site).await?;
                }
                let result =
                    purchases::prepare(&s.state, site, p, matches!(self, Self::Register)).await?;
                if p["action"] == "buy" {
                    let terms = &result["sale"];
                    let signed = json!({"subject":terms["subject"],"proof":terms["proof"]});
                    if !creator::verify(&s.state, &signed).await {
                        return Err("This offer has no current creator proof".into());
                    }
                }
                Ok(result)
            }
        }
    }
}
