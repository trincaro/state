use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path};

pub trait Client {
    async fn rpc(&mut self, method: &str, bytes: Vec<u8>) -> Vec<u8>;
}

#[derive(Deserialize, Serialize)]
struct Key {
    version: u32,
    domain: String,
    generation: u64,
    sequence: u64,
}
#[derive(Deserialize, Serialize)]
struct Reference {
    key: Key,
    sequence: u64,
    applied: openraft::LogId<u64>,
}

fn save(dir: &Path, name: String, bytes: &[u8]) {
    let mut file = fs::File::create_new(dir.join(name)).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(dir).unwrap().sync_all().unwrap();
}
fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn status(generation: u64, sealed: u64, retired: u64) -> Value {
    json!({"Status":{"generation":generation,"sealed":sealed,"retired":retired}})
}

async fn control(
    client: &mut impl Client,
    group: &str,
    method: &str,
    fields: &str,
    expected: Value,
) {
    let operation = if method == "Status" {
        r#""Status""#.to_string()
    } else {
        format!(r#"{{"{method}":{fields}}}"#)
    };
    let wire = format!(r#"{{"version":1,"group":{group},"operation":{operation}}}"#);
    let actual = parse(&client.rpc(method, wire.into_bytes()).await);
    assert_eq!(actual, expected, "{method}");
}

pub async fn exercise(client: &mut impl Client, group: [u8; 32], root: &Path) {
    let dir = root.join("worker-journal");
    fs::create_dir(&dir).unwrap();
    fs::File::open(root).unwrap().sync_all().unwrap();
    let group = json!(group).to_string();
    control(client, &group, "Status", "", status(1, 0, 0)).await;
    for (first, last) in [(1, 8), (9, 9)] {
        let mut acks = Vec::new();
        for n in first..=last {
            let intent = format!(
                r#"{{"Effect":{{"resource_group":"group-v1","configuration":"config-v1","guard_contract_version":"r3d-v0","request_scope":"internal-control","request_id":"1-{n}","binding":[255],"effect_spec":"effect-v1","candidate":"candidate","resource":"resource-1","operation":"increment-i64-v1","delta":1,"guard":"NoAuthority","expected_value":null,"at_commit_contract_version":"d1c-at-commit-v0"}}}}"#
            );
            let wire=format!(r#"{{"version":1,"group":{group},"key":{{"version":1,"domain":"registered-lifecycle","generation":1,"sequence":{n}}},"intent":{intent}}}"#).into_bytes();
            save(&dir, format!("{n}.request"), &wire);
            let outcome = client.rpc("Submit", wire.clone()).await;
            let result = parse(&outcome);
            let r = &result["Committed"];
            assert_eq!(r["version"], 1);
            assert_eq!(r["owner"], "reference-proposer");
            assert_eq!(r["reference"]["key"], parse(&wire)["key"]);
            assert_eq!(r["reference"]["sequence"], n);
            assert_eq!(r["intent"], parse(intent.as_bytes()));
            assert_eq!(
                r["result"],
                json!({"Effect":{"value":n,"authority_epoch":null,"fence":null}})
            );
            assert_eq!(
                parse(&client.rpc("Reconcile", wire).await),
                json!({"Historical":r})
            );
            let reference: Reference = serde_json::from_value(r["reference"].clone()).unwrap();
            let reference = serde_json::to_string(&reference).unwrap();
            assert_eq!(parse(reference.as_bytes()), r["reference"]);
            // The journal itself is this worker's durable application output.
            save(&dir, format!("{n}.outcome"), &outcome);
            acks.push(format!(r#"{{"reference":{reference},"intent":{intent}}}"#));
        }
        println!("verified effects {first}..={last}; {} retained", acks.len());
        let prefix = format!(r#"{{"generation":1,"through":{last}}}"#);
        control(
            client,
            &group,
            "SealThrough",
            &prefix,
            status(1, last, first - 1),
        )
        .await;
        for (i, ack) in acks.iter().enumerate() {
            if i + 1 == acks.len() {
                // The last receipt is still outstanding. Even a sealed prefix cannot retire.
                control(
                    client,
                    &group,
                    "RetireThrough",
                    &prefix,
                    status(1, last, first - 1),
                )
                .await;
            }
            control(
                client,
                &group,
                "AcknowledgeEffect",
                ack,
                json!("Acknowledged"),
            )
            .await;
        }
        control(
            client,
            &group,
            "RetireThrough",
            &prefix,
            status(1, last, last),
        )
        .await;
        let request = fs::read(dir.join(format!("{last}.request"))).unwrap();
        assert_eq!(parse(&client.rpc("Reconcile", request).await), "Retired");
        println!("retired through {last}");
    }
    control(
        client,
        &group,
        "AdvanceGeneration",
        r#"{"generation":1}"#,
        status(2, 0, 0),
    )
    .await;
    control(client, &group, "Status", "", status(2, 0, 0)).await;
    let old = fs::read(dir.join("1.request")).unwrap();
    assert_eq!(
        parse(&client.rpc("Reconcile", old).await),
        "ClosedGeneration"
    );
    println!("generation 2; old generation closed");
}
