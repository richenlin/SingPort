//! Mapping typed errors onto the one shape the UI understands.

use singport_config::ConfigError;
use singport_domain::{DomainError, ErrorCode};
use singport_engine::EngineError;
use singport_ipc::Problem;
use singport_platform::PlatformError;
use singport_store::StoreError;

pub fn from_domain(error: DomainError) -> Problem {
    Problem::from(error)
}

pub fn from_store(error: StoreError) -> Problem {
    match error {
        StoreError::Domain(error) => Problem::from(error),
        StoreError::NotFound(id) => {
            Problem::new(ErrorCode::NotFound.as_str(), false).with_detail(id)
        }
        StoreError::SchemaTooNew { found, supported } => Problem::storage(format!(
            "数据库版本 {found} 高于本版本支持的 {supported}，请升级 Singport"
        )),
        other => Problem::storage(other.to_string()),
    }
}

pub fn from_config(error: ConfigError) -> Problem {
    match error {
        ConfigError::NoCapableKernel(reason) => {
            Problem::new(ErrorCode::CoreMissing.as_str(), false).with_detail(if reason.is_empty() {
                "没有已安装的内核支持该节点".to_owned()
            } else {
                reason
            })
        }
        ConfigError::Unsupported { core, reason } => {
            // Transports only the removed Xray kernel had, and the VLESS
            // Encryption backstop: say why instead of surfacing the raw reason.
            let detail = if let Some(kind) = reason
                .strip_prefix("sing-box has no ")
                .and_then(|rest| rest.strip_suffix(" transport"))
            {
                format!(
                    "该节点使用 {kind} 传输，此前仅 Xray 内核支持；本应用现已仅使用 sing-box 内核，无法运行该节点。请切换其它节点或更换协议。"
                )
            } else if reason.contains("Xray") {
                format!(
                    "{reason}；本应用现已仅使用 sing-box 内核，无法运行该节点。请切换其它节点或更换协议。"
                )
            } else {
                format!("{core}: {reason}")
            };
            Problem::new(ErrorCode::UnsupportedProtocol.as_str(), false).with_detail(detail)
        }
        ConfigError::InvalidPlan(reason) => {
            Problem::new(ErrorCode::InvalidValue.as_str(), false).with_detail(reason)
        }
        ConfigError::Inconsistent(message) => Problem::config(message),
        ConfigError::Serialize(error) => Problem::internal(error.to_string()),
    }
}

pub fn from_engine(error: EngineError) -> Problem {
    let retryable = matches!(
        error.code(),
        ErrorCode::NetworkError | ErrorCode::CoreFailed | ErrorCode::Storage
    );
    let code = error.code();
    let detail = if let EngineError::MissingCore { core } = &error {
        format!("未找到所需的 {core} 内核，请先安装后重试。")
    } else {
        error.to_string()
    };
    Problem::new(code.as_str(), retryable).with_detail(detail)
}

pub fn from_platform(error: PlatformError) -> Problem {
    Problem::new(error.code().as_str(), false).with_detail(error.to_string())
}

pub fn internal(context: impl std::fmt::Display) -> Problem {
    Problem::internal(context.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_and_mkcp_get_removal_guidance() {
        for kind in ["xhttp", "mkcp"] {
            let problem = from_config(ConfigError::Unsupported {
                core: "sing-box",
                reason: format!("sing-box has no {kind} transport"),
            });
            assert_eq!(problem.code, "unsupported_protocol");
            let detail = problem.detail.unwrap();
            assert!(detail.contains(kind), "{detail}");
            assert!(detail.contains("Xray"), "{detail}");
            assert!(detail.contains("sing-box"), "{detail}");
            assert!(detail.contains("更换协议"), "{detail}");
        }
    }

    #[test]
    fn encryption_backstop_names_xray_and_the_alternative() {
        let problem = from_config(ConfigError::Unsupported {
            core: "sing-box",
            reason: "VLESS Encryption 只有已移除的 Xray 内核支持".to_owned(),
        });
        let detail = problem.detail.unwrap();
        assert!(detail.contains("VLESS Encryption"), "{detail}");
        assert!(detail.contains("sing-box"), "{detail}");
        assert!(detail.contains("更换协议"), "{detail}");
    }
}
