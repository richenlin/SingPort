//! cargo run --release -p singport-config --example routing_benchmark -- [output-dir]
//! Control-plane benchmark only; not a throughput or latency claim.
use singport_config::*;
use singport_domain::{Profile, Protocol};
use std::time::Instant;
fn main() {
    let output = std::env::args_os().nth(1).map(std::path::PathBuf::from);
    if let Some(dir) = &output {
        std::fs::create_dir_all(dir).unwrap();
    }
    println!("domains,compile_emit_us,bytes,route_objects");
    for count in [1_000, 10_000, 50_000] {
        let start = Instant::now();
        let rules = routing::deduplicate((0..count).map(|n| CustomRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            kind: RuleKind::DomainSuffix,
            value: format!("d{n}.example.com"),
            action: RuleAction::Proxy,
        }));
        let plan = SessionPlan {
            profile: Profile::new(
                "benchmark",
                "127.0.0.1",
                19999,
                Protocol::Vless {
                    id: uuid::Uuid::nil(),
                    flow: None,
                    encryption: None,
                },
            ),
            inbound: InboundPlan {
                listen: "127.0.0.1".into(),
                port: 19880,
                forwards: Vec::new(),
                lan: None,
                bridge: None,
                probe: None,
            },
            api: ApiPlan {
                port: 19882,
                secret: "local-benchmark".into(),
            },
            tun: None,
            external_tun: false,
            tailscale_routes: vec![],
            policy: RoutingMode::Rule,
            dns: DnsPlan::default(),
            rules,
            custom_rules_first: true,
            rule_sets: Vec::new(),
            sniffing: true,
            tcp_fast_open: false,
            mux: None,
            log_level: "warn".into(),
            block_ads: false,
            lan_direct: true,
            data_dir: ".".into(),
        };
        let config = emit(&plan).unwrap();
        let micros = start.elapsed().as_micros();
        let objects = {
            let json: serde_json::Value = serde_json::from_str(&config.body).unwrap();
            json["route"]["rules"].as_array().unwrap().len()
        };
        println!("{count},{micros},{},{objects}", config.body.len());
        if let Some(dir) = &output {
            std::fs::write(
                dir.join(format!("sing-box-{count}.{}", config.format.as_str())),
                config.body,
            )
            .unwrap();
            if count == 1_000 {
                let mut flow = plan.clone();
                flow.rules = vec![
                    CustomRule {
                        applications: Vec::new(),
                        process_names: Vec::new(),
                        kind: RuleKind::DomainSuffix,
                        value: "localhost".into(),
                        action: RuleAction::Direct,
                    },
                    CustomRule {
                        applications: Vec::new(),
                        process_names: Vec::new(),
                        kind: RuleKind::DomainSuffix,
                        value: "blocked.example.com".into(),
                        action: RuleAction::Block,
                    },
                    CustomRule {
                        applications: Vec::new(),
                        process_names: Vec::new(),
                        kind: RuleKind::DomainSuffix,
                        value: "example.com".into(),
                        action: RuleAction::Proxy,
                    },
                    CustomRule {
                        applications: Vec::new(),
                        process_names: Vec::new(),
                        kind: RuleKind::DomainSuffix,
                        value: "localhost".into(),
                        action: RuleAction::Proxy,
                    },
                ];
                flow.rules = routing::deduplicate(flow.rules);
                let fixture = emit(&flow).unwrap();
                std::fs::write(
                    dir.join(format!("sing-box-flow.{}", fixture.format.as_str())),
                    fixture.body,
                )
                .unwrap();
            }
        }
    }
}
