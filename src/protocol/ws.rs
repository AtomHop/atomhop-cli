use super::{BoxIo, bridge};
use crate::config::Node;
use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
pub async fn wrap(raw: BoxIo, node: &Node) -> Result<BoxIo> {
    let Some(ws) = &node.ws else { return Ok(raw) };
    let scheme = if node.tls { "wss" } else { "ws" };
    let mut request = format!("{scheme}://{}{}", node.addr, ws.path).into_client_request()?;
    for (name, value) in &ws.headers {
        request.headers_mut().insert(
            http::HeaderName::from_bytes(name.as_bytes())?,
            http::HeaderValue::from_str(value)?,
        );
    }
    let (stream, _) = tokio_tungstenite::client_async(request, raw)
        .await
        .map_err(|e| {
            if crate::probe::diagnostic_enabled()
                && let tokio_tungstenite::tungstenite::Error::Http(response) = e
            {
                eprintln!(
                    "probe stage=websocket index={} http={}",
                    node.index,
                    response.status().as_u16()
                );
            }
            anyhow::anyhow!("WebSocket upgrade failed")
        })?;
    let (mut tx, mut rx) = stream.split();
    Ok(bridge(move |mut input, mut output| async move {
        let up = async move {
            let mut buf = [0; 16384];
            loop {
                let n = input.read(&mut buf).await?;
                if n == 0 {
                    tx.close().await?;
                    break;
                }
                tx.send(Message::binary(buf[..n].to_vec())).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let down = async move {
            while let Some(msg) = rx.next().await {
                match msg? {
                    Message::Binary(data) => output.write_all(&data).await?,
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            output.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}
