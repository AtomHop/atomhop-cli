//! Multi-port nodes expose one QUIC service on a configured set of ports.
//! Present a stable peer to Quinn while keeping the previous receive socket
//! for one interval, so packets in flight are still deliverable.
use super::Datagram;
use crate::{config::Node, warp::stack::Stack};
use anyhow::Result;
use rand::Rng;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::time::{Instant, sleep};

async fn open(stack: Option<&Stack>, addr: SocketAddr) -> Result<Datagram> {
    match stack {
        Some(s) => s.udp(addr).await,
        None => Datagram::direct(addr).await,
    }
}
fn pick(choices: &[u16], last: Option<u16>) -> u16 {
    let size = choices.len();
    let mut rng = rand::thread_rng();
    if size < 2 {
        return choices[0];
    }
    if let Some(last) = last.and_then(|p| choices.iter().position(|v| *v == p)) {
        return choices[(last + rng.gen_range(1..size)) % size];
    }
    choices[rng.gen_range(0..size)]
}
pub async fn channel(
    n: &Node,
    mut target: SocketAddr,
    stack: Option<Arc<Stack>>,
) -> Result<Datagram> {
    if n.ports.is_empty() {
        return open(stack.as_deref(), target).await;
    }
    let choices = n.ports.clone();
    target.set_port(pick(&choices, None));
    let mut current = open(stack.as_deref(), target).await?;
    if choices.len() == 1 {
        return Ok(current);
    }
    let min = n.hop_interval;
    let max = n.tuning.hop_max.unwrap_or(min);
    let interval = move || Duration::from_secs(rand::thread_rng().gen_range(min..=max));
    let (pipe, mut peer) = Datagram::pair(current.local);
    tokio::spawn(async move {
        let timer = sleep(interval());
        tokio::pin!(timer);
        let mut previous: Option<Datagram> = None;
        loop {
            tokio::select! {
                _=peer.tx.closed()=>break,
                packet=peer.rx.recv()=>match packet{
                    Some(bytes)=>if current.tx.send(bytes).await.is_err(){break},
                    None=>break,
                },
                packet=current.rx.recv()=>match packet{
                    Some(bytes)=>{let _=peer.tx.try_send(bytes);}
                    None=>break,
                },
                packet=async{previous.as_mut().unwrap().rx.recv().await},if previous.is_some()=>match packet{
                    Some(bytes)=>{let _=peer.tx.try_send(bytes);}
                    None=>previous=None,
                },
                _= &mut timer=>{
                    timer.as_mut().reset(Instant::now()+interval());
                    let next=SocketAddr::new(target.ip(),pick(&choices,Some(target.port())));
                    if let Ok(channel)=open(stack.as_deref(),next).await{
                        previous=Some(std::mem::replace(&mut current,channel));
                        target=next;
                    }
                }
            }
        }
    });
    Ok(pipe)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn within_list_without_repeats() {
        let ports = [38172, 38175, 38176, 38177];
        let mut last = None;
        for _ in 0..80 {
            let p = pick(&ports, last);
            assert!(ports.contains(&p) && Some(p) != last);
            last = Some(p);
        }
    }
}
