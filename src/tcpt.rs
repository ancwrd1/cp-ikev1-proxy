use std::sync::Arc;

use futures_util::{SinkExt, stream::StreamExt};
use ipsec_ike::{
    ikev1::{codec::Ikev1Codec, service::Ikev1Service, session::Ikev1Session},
    model::Identity,
    session::SessionType,
    transport::{TcptDataType, TcptTransport, tcpt::TcptTransportCodec},
};
use tokio::net::TcpStream;
use tokio_util::codec::Decoder;

use crate::{
    ikev1::Ikev1SessionHandler,
    params::{CertType, ProxyParams},
    transport::SharedTransport,
};

pub struct TcptProxy {
    upstream: TcpStream,
    handler: Ikev1SessionHandler,
}

impl TcptProxy {
    pub async fn new(
        params: Arc<ProxyParams>,
        mut upstream: TcpStream,
        mut downstream: TcpStream,
    ) -> anyhow::Result<Self> {
        let mut hs_upstream = TcptTransportCodec::new(TcptDataType::Cmd).framed(&mut upstream);

        let mut hs_downstream = TcptTransportCodec::new(TcptDataType::Cmd).framed(&mut downstream);

        // first packet is a handshake for IKE
        let upstream_data = hs_upstream
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("upstream closed unexpectedly"))??;

        anyhow::ensure!(
            upstream_data.as_ref() != b"\0\0\0\x01\0\0\0\x04\0\0\0\x01",
            "ESP proxying is not implemented yet"
        );

        hs_downstream.send(upstream_data).await?;

        let downstream_data = hs_downstream
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("downstream closed unexpectedly"))??;

        hs_upstream.send(downstream_data).await?;

        let identity = match params.cert_type {
            Some(CertType::Pkcs12) => match (&params.cert_path, &params.cert_password) {
                (Some(path), Some(password)) => Identity::Pkcs12 {
                    data: std::fs::read(path)?,
                    password: password.clone().into(),
                    hybrid_auth: !params.no_mfa,
                },
                _ => anyhow::bail!("No PKCS12 path and password provided!"),
            },
            Some(CertType::Pkcs8) => match params.cert_path {
                Some(ref path) => Identity::Pkcs8 {
                    data: std::fs::read(path)?,
                    hybrid_auth: !params.no_mfa,
                },
                None => anyhow::bail!("No PKCS8 PEM path provided!"),
            },
            Some(CertType::Pkcs11) => match params.cert_password {
                Some(ref pin) => Identity::Pkcs11 {
                    driver_path: params.cert_path.clone().unwrap_or_else(|| "opensc-pkcs11.so".into()),
                    pin: pin.clone().into(),
                    key_id: params
                        .cert_id
                        .as_ref()
                        .map(|s| hex::decode(s.replace(':', "")).unwrap_or_default().into()),
                    hybrid_auth: !params.no_mfa,
                },
                None => anyhow::bail!("No PKCS11 pin provided!"),
            },

            None | Some(CertType::None) => Identity::None,
        };

        let session = Ikev1Session::new(identity, SessionType::Initiator)?;
        let codec = Ikev1Codec::new(session.clone());
        let transport = SharedTransport::new(Box::new(TcptTransport::with_stream(
            TcptDataType::Ike,
            downstream,
            Box::new(codec),
        )));
        let service = Ikev1Service::new(Box::new(transport.clone()), session)?;

        let session_handler = Ikev1SessionHandler::new(params, service, transport)?;

        Ok(Self {
            upstream,
            handler: session_handler,
        })
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        let mut upstream_framed = TcptTransportCodec::new(TcptDataType::Ike).framed(&mut self.upstream);

        while let Some(Ok(msg)) = upstream_framed.next().await {
            for data in self.handler.on_upstream_message(msg).await? {
                if !data.is_empty() {
                    upstream_framed.send(data).await?;
                }
            }
        }

        Ok(())
    }
}
