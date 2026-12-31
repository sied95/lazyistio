//! Against a server that answers the way GitHub does.

use super::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use rstest::rstest;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const NEXT: Version = Version([9, 1, 0]);

/// Serves `v9.1.0`, whose files are behind a redirect.
async fn github(archive: Vec<u8>, sums: String) -> Github {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let base = url.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let path = request.split(' ').nth(1).unwrap();
            let redirect = |to: String| {
                format!("HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\n\r\n")
            };
            let (head, body) = if path.ends_with("/releases/latest") {
                (redirect(format!("{base}/releases/tag/v9.1.0")), &b""[..])
            } else if let Some(file) = path.strip_prefix("/releases/download/v9.1.0/") {
                (redirect(format!("{base}/files/{file}")), &b""[..])
            } else {
                let body = match path.strip_prefix("/files/") {
                    Some("SHA256SUMS") => sums.as_bytes(),
                    Some(_) => &archive[..],
                    None => panic!("{path}"),
                };
                let length = body.len();
                (
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n"),
                    body,
                )
            };
            stream.write_all(head.as_bytes()).await.unwrap();
            let _ = stream.write_all(body).await;
        }
    });
    Github::at(url)
}

fn archive(program: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let changelog = "## 9.1.0\n\n- **More**: of it\n\n## 9.0.0\n\n- Less\n";
    for (name, text) in [("lazyistio", program), ("CHANGELOG.md", changelog)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o755);
        tar.append_data(&mut header, name, text.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn sums(archive: &[u8]) -> String {
    let name = install::archive_name().unwrap();
    format!("{:x}  {name}\n", Sha256::digest(archive))
}

/// A folder of its own with the old program, gone when the test ends.
struct Installed(PathBuf);

impl Installed {
    fn new(test: &str) -> Self {
        let folder = format!("lazyistio-update-{test}-{}", std::process::id());
        let folder = std::env::temp_dir().join(folder);
        fs::create_dir_all(&folder).unwrap();
        let out = Self(folder);
        fs::write(out.program(), "old").unwrap();
        fs::set_permissions(out.program(), fs::Permissions::from_mode(0o755)).unwrap();
        out
    }

    fn program(&self) -> PathBuf {
        self.0.join("lazyistio")
    }

    fn offer(&self) -> Offer {
        Offer {
            version: NEXT,
            path: self.program(),
            how: How::Here { size: None },
        }
    }

    fn files(&self) -> Vec<PathBuf> {
        let files = fs::read_dir(&self.0).unwrap();
        files.map(|f| f.unwrap().path()).collect()
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[rstest]
#[case("v0.10.0", Some([0, 10, 0]))]
#[case("1.2.3", Some([1, 2, 3]))]
#[case("v1.2", None)]
#[case("v1.2.3.4", None)]
#[case("v1.2.3-rc.1", None)]
#[case("latest", None)]
fn versions(#[case] text: &str, #[case] expected: Option<[u64; 3]>) {
    assert_eq!(Version::parse(text), expected.map(Version));
}

#[test]
fn versions_are_compared_by_number() {
    assert!(Version::parse("v0.10.0") > Version::parse("v0.9.9"));
    assert_eq!(
        format!("v{}", env!("CARGO_PKG_VERSION")),
        Version::current().to_string()
    );
}

#[tokio::test]
async fn the_program_is_replaced() {
    let installed = Installed::new("replaced");
    let program = "#!/bin/sh\necho lazyistio 9.1.0\n";
    let archive = archive(program);
    let size = archive.len() as u64;
    let github = github(archive.clone(), sums(&archive)).await;
    assert_eq!(github.latest().await.unwrap(), NEXT);
    let name = install::archive_name().unwrap();
    assert_eq!(github.size(NEXT, &name).await.unwrap(), Some(size));

    let steps = Mutex::new(Vec::new());
    let news = fetch_and_replace(&github, &installed.offer(), |step| {
        steps.lock().unwrap().push(step)
    })
    .await
    .unwrap();
    assert_eq!(news.len(), 1);
    assert_eq!(news[0].title.as_deref(), Some("More"));
    assert_eq!(fs::read_to_string(installed.program()).unwrap(), program);
    let mode = fs::metadata(installed.program())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(installed.files(), [installed.program()]);
    let steps = steps.into_inner().unwrap();
    let whole = Step::Download {
        done: size,
        total: Some(size),
    };
    assert_eq!(
        steps[steps.len() - 3..],
        [whole, Step::Verify, Step::Install]
    );
}

#[rstest]
#[case::wrong_checksum("#!/bin/sh\necho lazyistio 9.1.0\n", true, "does not match")]
#[case::other_version("#!/bin/sh\necho lazyistio 9.0.0\n", false, "does not run here")]
#[case::does_not_start("#!/bin/sh\nexit 1\n", false, "does not run here")]
#[tokio::test]
async fn a_bad_download_changes_nothing(
    #[case] program: &str,
    #[case] damaged: bool,
    #[case] expected: &str,
) {
    let installed = Installed::new(&format!("bad-{}-{damaged}", program.len()));
    let archive = archive(program);
    let sums = sums(if damaged { b"other" } else { &archive });
    let github = github(archive, sums).await;
    let error = fetch_and_replace(&github, &installed.offer(), |_| {}).await;
    let error = format!("{:#}", error.unwrap_err());
    assert!(error.contains(expected), "{error}");
    assert_eq!(fs::read_to_string(installed.program()).unwrap(), "old");
    assert_eq!(installed.files(), [installed.program()]);
}
