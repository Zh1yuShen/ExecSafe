//! Benchmark-only transport to the supervising process's private Unix socket.
//! The app-server loop still uses its normal Responses event decoder.

pub(super) async fn stream(
    socket: std::ffi::OsString,
    request: super::Request,
) -> Result<super::StreamResponse, super::TransportError> {
    use super::{Bytes, HeaderMap, Method, StatusCode, TransportError};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    if request.method != Method::POST || request.url != "http://127.0.0.1:9/v1/responses" {
        return Err(TransportError::Build("Unexpected benchmark model endpoint".into()));
    }
    let body = request.prepare_body_for_send().map_err(TransportError::Build)?;
    if body.headers.contains_key(http::header::CONTENT_ENCODING) {
        return Err(TransportError::Build("Benchmark request must be uncompressed".into()));
    }
    let mut connection = UnixStream::connect(std::path::PathBuf::from(socket))
        .await
        .map_err(|err| TransportError::Network(err.to_string()))?;
    connection.write_all(&body.body_bytes()).await.map_err(io_error)?;
    connection.write_all(b"\n").await.map_err(io_error)?;
    connection.shutdown().await.map_err(io_error)?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response).await.map_err(io_error)?;
    let (status, payload) = response.split_first().ok_or_else(||
        TransportError::Build("Empty benchmark model response".into()))?;
    let mut headers = HeaderMap::new();
    if *status == b'E' {
        return Err(TransportError::Http {
            status: StatusCode::BAD_REQUEST,
            url: None,
            headers: None,
            body: Some(String::from_utf8_lossy(payload).into_owned()),
            retry_after: None,
        });
    }
    if *status != b'S' {
        return Err(TransportError::Build("Invalid benchmark model response".into()));
    }
    headers.insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("text/event-stream"));
    Ok(super::StreamResponse {
        status: StatusCode::OK,
        headers,
        bytes: Box::pin(futures::stream::once(std::future::ready(Ok(Bytes::copy_from_slice(payload))))),
    })
}

fn io_error(err: std::io::Error) -> super::TransportError {
    super::TransportError::Network(err.to_string())
}
