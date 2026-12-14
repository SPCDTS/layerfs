//! S3 multipart upload: create, equal-sized parts, complete; abort on any
//! failure, a stop included. Each request is sent once. An abort is a new
//! request that discards the upload, not a resend of the failed one.
use super::client::{hash_span, metadata_headers, refused, xml_text, S3Client};
use super::http::Body;
use super::sign;
use super::types::{check_stop, Metadata, RemoteError, Span, TransferObserver};
use std::collections::BTreeMap;
use std::fs::File;

const MIB: u64 = 1024 * 1024;
/// Smallest part (all but the last).
pub const MIN_PART: u64 = 5 * MIB;
/// Largest part.
pub const MAX_PART: u64 = 5 * 1024 * MIB;
/// Most parts in one upload.
pub const MAX_PARTS: u64 = 10_000;

pub(crate) fn check_part(size: u64) -> Result<(), RemoteError> {
    if !(MIN_PART..=MAX_PART).contains(&size) {
        return Err(RemoteError::Invalid(format!(
            "multipart part size {size} outside {MIN_PART}..={MAX_PART}"
        )));
    }
    Ok(())
}

/// The part size for `length` bytes: `configured`, raised to whole MiB
/// when `length` would otherwise need more than `MAX_PARTS` parts.
pub fn part_size(length: u64, configured: u64) -> Result<u64, RemoteError> {
    let needed = length.div_ceil(MAX_PARTS).div_ceil(MIB) * MIB;
    let size = configured.max(needed);
    check_part(size)?;
    Ok(size)
}

enum UploadSource<'a> {
    File { file: &'a mut File, offset: u64 },
    Bytes(&'a [u8]),
}

impl UploadSource<'_> {
    #[allow(clippy::too_many_arguments)]
    fn send_part(
        &mut self,
        client: &S3Client,
        object: &str,
        upload: &str,
        number: u64,
        offset: u64,
        length: u64,
        observer: Option<&dyn TransferObserver>,
    ) -> Result<String, RemoteError> {
        let query = [
            ("partNumber", number.to_string()),
            ("uploadId", upload.to_owned()),
        ];
        let reply = match self {
            Self::File { file, offset: base } => {
                let span = Span {
                    offset: *base + offset,
                    length,
                };
                let payload = hash_span(file, span, observer)?;
                client.send_with(
                    "PUT",
                    object,
                    &query,
                    BTreeMap::new(),
                    Body::File { file, span },
                    payload,
                    None,
                    observer,
                )?
            }
            Self::Bytes(all) => {
                let start = offset as usize;
                let end = start + length as usize;
                let slice = &all[start..end];
                let payload = sign::hash(slice);
                client.send_with(
                    "PUT",
                    object,
                    &query,
                    BTreeMap::new(),
                    Body::Bytes(slice),
                    payload,
                    None,
                    observer,
                )?
            }
        };
        if reply.status != 200 {
            return Err(refused(&reply));
        }
        reply
            .headers
            .get("etag")
            .filter(|etag| !etag.is_empty())
            .cloned()
            .ok_or_else(|| RemoteError::Uncertain(format!("part {number} of {object}: no ETag")))
    }
}

pub(crate) fn upload_file(
    client: &S3Client,
    object: &str,
    file: &mut File,
    span: Span,
    metadata: &Metadata,
    observer: Option<&dyn TransferObserver>,
) -> Result<(), RemoteError> {
    upload_source(
        client,
        object,
        UploadSource::File {
            file,
            offset: span.offset,
        },
        span.length,
        metadata,
        observer,
    )
}

pub(crate) fn upload_bytes(
    client: &S3Client,
    object: &str,
    bytes: &[u8],
    metadata: &Metadata,
    observer: Option<&dyn TransferObserver>,
) -> Result<(), RemoteError> {
    upload_source(
        client,
        object,
        UploadSource::Bytes(bytes),
        bytes.len() as u64,
        metadata,
        observer,
    )
}

fn upload_source(
    client: &S3Client,
    object: &str,
    mut source: UploadSource<'_>,
    total_length: u64,
    metadata: &Metadata,
    observer: Option<&dyn TransferObserver>,
) -> Result<(), RemoteError> {
    let size = part_size(total_length, client.config().part_size)?;
    let max_request = client.config().limits.max_request;
    if size > max_request {
        return Err(RemoteError::Invalid(format!(
            "{total_length} bytes need parts of {size}, above the provider's request limit {max_request}"
        )));
    }
    let upload = create(client, object, metadata, observer)?;
    let mut completing = false;
    let result = (|| {
        let mut etags = Vec::new();
        let mut offset = 0;
        while offset < total_length {
            check_stop(observer)?;
            let length = size.min(total_length - offset);
            let number = etags.len() as u64 + 1;
            etags
                .push(source.send_part(client, object, &upload, number, offset, length, observer)?);
            offset += length;
        }
        check_stop(observer)?;
        completing = true;
        complete(client, object, &upload, &etags, observer)
    })();
    match result {
        Ok(()) => Ok(()),
        Err(cause) => match abort(client, object, &upload) {
            Ok(()) => Err(cause),
            Err(abort) => match cause {
                // a completion of unknown outcome may have replaced the
                // object, so the upload's outcome stays unknown
                RemoteError::Uncertain(why) if completing => Err(RemoteError::Uncertain(format!(
                    "{why}; abort of multipart upload {upload} failed ({abort}), its parts may remain"
                ))),
                // a part failed: the object was not replaced
                cause => Err(RemoteError::PartsLeft {
                    cause: Box::new(cause),
                    upload,
                    abort: Box::new(abort),
                }),
            },
        },
    }
}

fn create(
    client: &S3Client,
    object: &str,
    metadata: &Metadata,
    observer: Option<&dyn TransferObserver>,
) -> Result<String, RemoteError> {
    let mut headers = metadata_headers(metadata);
    headers.insert(
        "content-type".to_owned(),
        "application/octet-stream".to_owned(),
    );
    let reply = client.send_with(
        "POST",
        object,
        &[("uploads", String::new())],
        headers,
        Body::Empty,
        sign::hash(&[]),
        None,
        observer,
    )?;
    if reply.status != 200 {
        return Err(refused(&reply));
    }
    xml_text(&String::from_utf8_lossy(&reply.body), "UploadId")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| RemoteError::Uncertain(format!("POST {object}?uploads: no UploadId")))
}

fn complete(
    client: &S3Client,
    object: &str,
    upload: &str,
    etags: &[String],
    observer: Option<&dyn TransferObserver>,
) -> Result<(), RemoteError> {
    let mut body = String::from("<CompleteMultipartUpload>");
    for (index, etag) in etags.iter().enumerate() {
        let etag = etag.replace('&', "&amp;").replace('<', "&lt;");
        body.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
            index + 1
        ));
    }
    body.push_str("</CompleteMultipartUpload>");
    let reply = client.send_with(
        "POST",
        object,
        &[("uploadId", upload.to_owned())],
        BTreeMap::from([("content-type".to_owned(), "application/xml".to_owned())]),
        Body::Bytes(body.as_bytes()),
        sign::hash(body.as_bytes()),
        None,
        observer,
    )?;
    let text = String::from_utf8_lossy(&reply.body);
    if reply.status != 200 || text.contains("<Error>") {
        return Err(refused(&reply));
    }
    if !text.contains("<CompleteMultipartUploadResult") {
        return Err(RemoteError::Uncertain(format!(
            "complete {object}: no result in the reply"
        )));
    }
    Ok(())
}

/// Discards upload `upload` and its parts. An absent upload is not an error.
/// It releases remote state, so it is sent without stop checking: a
/// stopped upload still aborts (layerfs-project#224 A1).
pub(crate) fn abort(client: &S3Client, object: &str, upload: &str) -> Result<(), RemoteError> {
    let reply = client.send_with(
        "DELETE",
        object,
        &[("uploadId", upload.to_owned())],
        BTreeMap::new(),
        Body::Empty,
        sign::hash(&[]),
        None,
        None,
    )?;
    match reply.status {
        200 | 204 | 404 => Ok(()),
        _ => Err(refused(&reply)),
    }
}
