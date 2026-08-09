//! Visual simulator backend.
//!
//! A loopback HTTP gateway in front of `gp-ipc`. The browser cannot speak a Unix
//! domain socket, so this process is the local backend the specification calls
//! for — it is not pretending the page talks to a UDS.
//!
//! The server holds no protocol state of its own. Every request is an IPC
//! command; every response is a recorded, deterministic trace.

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};

use gp_ipc::{Command, Envelope, Response};

/// The single-page frontend, compiled into the binary so the demo has no assets
/// to lose on the day.
pub const INDEX_HTML: &str = include_str!("index.html");

/// Refuse anything larger than this on the command endpoint.
const MAX_BODY: usize = 1 << 20;

pub fn serve(port: u16) -> Result<(), String> {
    // Loopback only. This exposes a simulator, not a service.
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let server = tiny_http::Server::http(addr).map_err(|e| e.to_string())?;
    println!("Guardian Protocol simulator: http://127.0.0.1:{port}");
    println!("{}", gp_crypto_pq_status());
    println!("Press Ctrl-C to stop.");

    for mut request in server.incoming_requests() {
        let response = route(&mut request);
        let _ = request.respond(response);
    }
    Ok(())
}

fn gp_crypto_pq_status() -> String {
    match gp_ipc::handle(Command::Info) {
        Response::Info { pq_status, .. } => pq_status,
        _ => String::new(),
    }
}

fn route(request: &mut tiny_http::Request) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let url = request.url().split('?').next().unwrap_or("/").to_string();
    match (request.method(), url.as_str()) {
        (tiny_http::Method::Get, "/") | (tiny_http::Method::Get, "/index.html") => {
            html(INDEX_HTML)
        }
        (tiny_http::Method::Post, "/api") => {
            let mut body = String::new();
            let limit = request
                .body_length()
                .map(|n| n.min(MAX_BODY))
                .unwrap_or(MAX_BODY);
            if request
                .as_reader()
                .take(limit as u64)
                .read_to_string(&mut body)
                .is_err()
            {
                return json_error(400, 0, "could not read the request body");
            }
            handle_api(&body)
        }
        _ => json_error(404, 0, "not found"),
    }
}

fn handle_api(body: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let envelope: Envelope<Command> = match serde_json::from_str(body) {
        Ok(e) => e,
        Err(e) => return json_error(400, 0, &format!("malformed command: {e}")),
    };
    if let Err(e) = envelope.check_version() {
        return json_error(400, envelope.id, &e.to_string());
    }
    let response = gp_ipc::handle(envelope.body);
    let out = Envelope::new(envelope.id, response);
    match serde_json::to_string(&out) {
        Ok(text) => json(200, text),
        Err(e) => json_error(500, envelope.id, &e.to_string()),
    }
}

fn html(body: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(body).with_header(
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
            .expect("static header"),
    )
}

fn json(status: u16, body: String) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(body)
        .with_status_code(status)
        .with_header(
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                .expect("static header"),
        )
}

fn json_error(status: u16, id: u64, message: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let body = Envelope::new(
        id,
        Response::Error {
            message: message.to_string(),
        },
    );
    json(
        status,
        serde_json::to_string(&body).unwrap_or_else(|_| "{}".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_is_embedded_and_self_contained() {
        assert!(INDEX_HTML.contains("<title>"));
        // No external fetches: a demo machine may well be offline.
        assert!(!INDEX_HTML.contains("http://cdn"));
        assert!(!INDEX_HTML.contains("https://"));
    }

    #[test]
    fn the_page_states_the_post_quantum_caveat() {
        assert!(INDEX_HTML.contains("post-quantum") || INDEX_HTML.contains("POST-QUANTUM"));
    }
}
