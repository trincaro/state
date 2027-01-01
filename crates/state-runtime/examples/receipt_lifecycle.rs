//! One-shot worker on a fresh reference group. See docs/D1F-LIFECYCLE.md.
#[path = "receipt_lifecycle/flow.rs"]
mod flow;
use prost::bytes::{Buf, BufMut};
use std::fs;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
struct Raw;
impl Codec for Raw {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = Self;
    type Decoder = Self;
    fn encoder(&mut self) -> Self {
        Self
    }
    fn decoder(&mut self) -> Self {
        Self
    }
}
impl Encoder for Raw {
    type Item = Vec<u8>;
    type Error = tonic::Status;
    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        dst.put_slice(&item);
        Ok(())
    }
}
impl Decoder for Raw {
    type Item = Vec<u8>;
    type Error = tonic::Status;
    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        Ok(Some(src.copy_to_bytes(src.remaining()).to_vec()))
    }
}
fn identity(name: &str) -> Identity {
    Identity::from_pem(
        fs::read(format!("{name}.pem")).unwrap(),
        fs::read(format!("{name}.key")).unwrap(),
    )
}

struct Consumer(tonic::client::Grpc<tonic::transport::Channel>);
impl flow::Client for Consumer {
    async fn rpc(&mut self, method: &str, bytes: Vec<u8>) -> Vec<u8> {
        let service = match method {
            "Submit" | "Reconcile" => "trincaro.state.d1f.v1.Effects",
            _ => "trincaro.state.d1f.lifecycle.v1.Lifecycle",
        };
        let path = format!("/{service}/{method}").parse().unwrap();
        self.0.ready().await.unwrap();
        let request = tonic::Request::new(tokio_stream::iter([bytes]));
        self.0
            .client_streaming(request, path, Raw)
            .await
            .expect("stop: outcome may be unknown; retain journal and reconcile")
            .into_inner()
    }
}
#[tokio::main]
async fn main() {
    let addr: std::net::SocketAddr = std::env::args()
        .nth(1)
        .expect("leader IP:port")
        .parse()
        .unwrap();
    let group: [u8; 32] = serde_json::from_slice(&fs::read("group.json").unwrap()).unwrap();
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(fs::read("consumer-ca.pem").unwrap()))
        .identity(identity("client"))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://{addr}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    flow::exercise(
        &mut Consumer(tonic::client::Grpc::new(channel)),
        group,
        std::path::Path::new("."),
    )
    .await;
}
