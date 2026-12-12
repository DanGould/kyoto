use bip324::futures::ProtocolReader;
use bip324::serde::NetworkMessage;
use bip324::PacketType;
use bitcoin::consensus::{deserialize, deserialize_partial};
use bitcoin::p2p::message::RawNetworkMessage;
use bitcoin::Network;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use super::error::ReaderError;
use super::V1Header;

const MAX_MESSAGE_BYTES: u32 = 1024 * 1024 * 32;

/// A connection's read half on which the remote closing the connection is an
/// error. `AsyncRead` reports end of stream as a read that adds no bytes, and
/// the BIP 324 packet reader (bip324 0.10) does not return on such a read, so
/// without this a peer that closed an encrypted connection was noticed only
/// when a request to it timed out, or at the next ping two minutes later.
pub(crate) struct EofIsError<R>(pub(crate) R);

impl<R: AsyncRead + Unpin> AsyncRead for EofIsError<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let asked = buf.remaining() > 0;
        match Pin::new(&mut self.0).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if asked && buf.filled().len() == before => {
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
            other => other,
        }
    }
}

/// Decode the contents of a genuine BIP 324 packet.
fn decode_v2(contents: &[u8]) -> Result<NetworkMessage, ReaderError> {
    // bip324's decoder indexes the message type byte, and the twelve bytes of a
    // type without a short id, without checking the length: a short packet from
    // the peer would panic the reader.
    match contents {
        [] => return Err(ReaderError::InvalidDeserialization),
        [0, name @ ..] if name.len() < 12 => return Err(ReaderError::InvalidDeserialization),
        _ => {}
    }
    Ok(bip324::serde::deserialize(contents)?)
}

pub(crate) enum MessageParser<R: AsyncRead + Send + Sync + Unpin> {
    V2(ProtocolReader<R>),
    V1(R, Network),
}

impl<R: AsyncRead + Send + Sync + Unpin> MessageParser<R> {
    pub async fn read_message(&mut self) -> Result<Option<NetworkMessage>, ReaderError> {
        match self {
            MessageParser::V2(reader) => {
                let payload = reader.read().await?;
                match payload.packet_type() {
                    PacketType::Genuine => Ok(Some(decode_v2(payload.contents())?)),
                    PacketType::Decoy => Ok(None),
                }
            }
            MessageParser::V1(stream, network) => {
                let mut message_buf = vec![0_u8; 24];
                let _ = stream.read_exact(&mut message_buf).await?;
                let header: V1Header = deserialize_partial(&message_buf)?.0;
                // Nonsense for our network
                if header.magic != network.magic() {
                    return Err(ReaderError::InvalidDeserialization);
                }
                // Message is too long
                if header.length > MAX_MESSAGE_BYTES {
                    return Err(ReaderError::MessageTooLarge);
                }
                let mut contents_buf = vec![0_u8; header.length as usize];
                let _ = stream.read_exact(&mut contents_buf).await?;
                message_buf.extend_from_slice(&contents_buf);
                let message: RawNetworkMessage = deserialize(&message_buf)?;
                Ok(Some(message.into_payload()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_v2_packet_too_short_for_its_message_type_is_refused() {
        // Empty contents, and a long message type cut short.
        assert!(decode_v2(&[]).is_err());
        assert!(decode_v2(&[0, 4, 0]).is_err());
        assert!(decode_v2(&[0; 12]).is_err());
        // Twelve bytes of message type and no payload: a valid verack.
        let mut verack = vec![0u8];
        verack.extend_from_slice(b"verack\0\0\0\0\0\0");
        assert!(matches!(decode_v2(&verack), Ok(NetworkMessage::Verack)));
    }
}
