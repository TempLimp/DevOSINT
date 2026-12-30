//! Read-only EXIF header reader for JPEG, TIFF, PNG and WebP. A port of web.py's, kept as lenient.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::{Map, Value, json};

pub type Meta = Map<String, Value>;

/// Tag names by id. Ids 1 to 6 are only used in the GPS directory.
fn tag_name(tag: u16, gps: bool) -> Option<&'static str> {
    Some(match (gps, tag) {
        (true, 1) => "GPSLatitudeRef",
        (true, 2) => "GPSLatitude",
        (true, 3) => "GPSLongitudeRef",
        (true, 4) => "GPSLongitude",
        (true, 5) => "GPSAltitudeRef",
        (true, 6) => "GPSAltitude",
        (false, 0x010E) => "ImageDescription",
        (false, 0x010F) => "Make",
        (false, 0x0110) => "Model",
        (false, 0x0112) => "Orientation",
        (false, 0x0131) => "Software",
        (false, 0x0132) => "ModifyDate",
        (false, 0x013B) => "Artist",
        (false, 0x8298) => "Copyright",
        (false, 0x829A) => "ExposureTime",
        (false, 0x829D) => "FNumber",
        (false, 0x8827) => "ISO",
        (false, 0x9003) => "DateTimeOriginal",
        (false, 0x9004) => "CreateDate",
        (false, 0x920A) => "FocalLength",
        (false, 0xA002 | 0x0100) => "ImageWidth",
        (false, 0xA003 | 0x0101) => "ImageHeight",
        (false, 0xA434) => "LensModel",
        _ => return None,
    })
}

struct Tiff<'a> {
    data: &'a [u8],
    little: bool,
    visited: Vec<usize>,
    out: Meta,
    gps: Meta,
}

impl Tiff<'_> {
    fn u16(&self, at: usize) -> Option<u16> {
        let bytes = self.data.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    }

    fn u32(&self, at: usize) -> Option<u32> {
        let bytes = self.data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    /// Decode the value of the directory entry at `entry`. Fractions become [numerator, denominator].
    fn value(&self, entry: usize) -> Option<Value> {
        let kind = self.u16(entry + 2)?;
        let count = self.u32(entry + 4)? as usize;
        let size = match kind {
            1 | 2 => 1,
            3 => 2,
            4 | 9 => 4,
            5 | 10 => 8,
            _ => return None,
        };
        if !(1..=4096).contains(&count) {
            return None;
        }
        let start = if size * count <= 4 {
            entry + 8
        } else {
            self.u32(entry + 8)? as usize
        };
        let bytes = self.data.get(start..start.checked_add(size * count)?)?;
        if kind == 2 {
            let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
            let text = String::from_utf8_lossy(&bytes[..end]).trim().to_owned();
            return (!text.is_empty()).then_some(text.into());
        }
        let one = |i: usize| -> Option<Value> {
            let at = start + i * size;
            Some(match kind {
                1 => bytes[i].into(),
                3 => self.u16(at)?.into(),
                4 => self.u32(at)?.into(),
                9 => (self.u32(at)? as i32).into(),
                5 => json!([self.u32(at)?, self.u32(at + 4)?]),
                _ => json!([self.u32(at)? as i32, self.u32(at + 4)? as i32]),
            })
        };
        if count == 1 {
            one(0)
        } else {
            (0..count).map(one).collect()
        }
    }

    fn walk(&mut self, offset: usize, gps: bool) {
        if offset < 8 || self.visited.contains(&offset) {
            return;
        }
        let Some(entries) = self.u16(offset) else {
            return;
        };
        self.visited.push(offset);
        if entries > 256 {
            return;
        }
        for i in 0..usize::from(entries) {
            let entry = offset + 2 + i * 12;
            if entry + 12 > self.data.len() {
                break;
            }
            let tag = self.u16(entry).unwrap_or_default();
            let is_pointer = self.u16(entry + 2) == Some(4) && self.u32(entry + 4) == Some(1);
            if is_pointer && matches!(tag, 0x8769 | 0x8825) {
                let target = self.u32(entry + 8).unwrap_or_default() as usize;
                self.walk(target, tag == 0x8825);
            } else if let Some(name) = tag_name(tag, gps)
                && let Some(value) = self.value(entry)
            {
                let target = if gps { &mut self.gps } else { &mut self.out };
                target.entry(name).or_insert(value);
            }
        }
    }
}

/// The numerator and denominator of a fraction whose denominator is not zero.
fn fraction(value: Option<&Value>) -> Option<(f64, f64)> {
    let [n, d] = value?.as_array()?.as_slice() else {
        return None;
    };
    let (n, d) = (n.as_f64()?, d.as_f64()?);
    (d != 0.0).then_some((n, d))
}

fn degrees(value: Option<&Value>) -> Option<f64> {
    let [d, m, s] = value?.as_array()?.as_slice() else {
        return None;
    };
    let part = |v| fraction(Some(v)).map(|(n, d)| n / d);
    Some(part(d)? + part(m)? / 60.0 + part(s)? / 3600.0)
}

/// Format like C's and Python's "%.{digits}g".
fn general(x: f64, digits: usize) -> String {
    if x == 0.0 {
        return "0".into();
    }
    let scientific = format!("{x:.*e}", digits - 1);
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let trim = |s: &str| match s.contains('.') {
        true => s.trim_end_matches('0').trim_end_matches('.').to_owned(),
        false => s.to_owned(),
    };
    if exponent < -4 || exponent >= digits as i32 {
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{}e{sign}{:02}", trim(mantissa), exponent.abs());
    }
    trim(&format!("{x:.*}", (digits as i32 - 1 - exponent) as usize))
}

fn parse_tiff(data: &[u8]) -> Meta {
    let little = data.starts_with(b"II*\0");
    if data.len() < 8 || !(little || data.starts_with(b"MM\0*")) {
        return Meta::new();
    }
    let mut tiff = Tiff {
        data,
        little,
        visited: Vec::new(),
        out: Meta::new(),
        gps: Meta::new(),
    };
    tiff.walk(tiff.u32(4).unwrap_or_default() as usize, false);
    let Tiff { mut out, gps, .. } = tiff;

    if let Some((n, d)) = fraction(out.get("ExposureTime")) {
        let whole = 0.0 < n && n < d && d % n == 0.0;
        let text = if whole {
            format!("1/{} s", d / n)
        } else {
            format!("{} s", general(n / d, 4))
        };
        out.insert("ExposureTime".into(), text.into());
    }
    if let Some((n, d)) = fraction(out.get("FNumber")) {
        out.insert("FNumber".into(), format!("f/{}", general(n / d, 2)).into());
    }
    if let Some((n, d)) = fraction(out.get("FocalLength")) {
        out.insert("FocalLength".into(), format!("{:.1} mm", n / d).into());
    }
    let latitude = degrees(gps.get("GPSLatitude"));
    if let (Some(lat), Some(lon)) = (latitude, degrees(gps.get("GPSLongitude"))) {
        let hemisphere = |name: &str, default: &str| {
            let text = gps
                .get(name)
                .map_or_else(|| default.into(), crate::web::text);
            text.to_uppercase().chars().take(1).collect::<String>()
        };
        let (ns, ew) = (
            hemisphere("GPSLatitudeRef", "N"),
            hemisphere("GPSLongitudeRef", "E"),
        );
        out.insert(
            "GPSCoordinates".into(),
            format!("{lat:.6}° {ns}, {lon:.6}° {ew}").into(),
        );
    }
    if let Some((n, d)) = fraction(gps.get("GPSAltitude")) {
        let sign = if gps.get("GPSAltitudeRef") == Some(&json!(1)) {
            -1.0
        } else {
            1.0
        };
        out.insert(
            "GPSAltitude".into(),
            format!("{:.1} m", sign * n / d).into(),
        );
    }
    out
}

/// Add "Dimensions" from the width and height, if missing.
pub fn finalize_dimensions(meta: &mut Meta) {
    let part = |name: &str| {
        meta.get(name)
            .filter(|v| crate::web::truthy(v))
            .map(crate::web::text)
    };
    if let (Some(w), Some(h)) = (part("ImageWidth"), part("ImageHeight")) {
        meta.entry("Dimensions")
            .or_insert(format!("{w} × {h}").into());
    }
}

fn be(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |n, b| n << 8 | usize::from(*b))
}

fn set_size(meta: &mut Meta, width: usize, height: usize) {
    meta.entry("ImageWidth").or_insert(width.into());
    meta.entry("ImageHeight").or_insert(height.into());
}

fn strip_exif_header(chunk: &[u8]) -> &[u8] {
    chunk.strip_prefix(b"Exif\0\0").unwrap_or(chunk)
}

fn read_jpeg(head: &[u8], meta: &mut Meta) {
    let mut pos = 2;
    while pos + 4 <= head.len() && head[pos] == 0xFF {
        let marker = head[pos + 1];
        pos += 2;
        if matches!(marker, 0xD0..=0xD9) {
            continue;
        }
        let length = be(&head[pos..pos + 2]);
        if marker == 0xDA || length < 2 || pos + length > head.len() {
            break;
        }
        let payload = &head[pos + 2..pos + length];
        if marker == 0xE1 && payload.starts_with(b"Exif\0\0") {
            meta.extend(parse_tiff(&payload[6..]));
        } else if matches!(marker, 0xC0..=0xC2) && payload.len() >= 5 {
            set_size(meta, be(&payload[3..5]), be(&payload[1..3]));
        }
        pos += length;
    }
}

fn read_png(head: &[u8], meta: &mut Meta) {
    let mut pos = 8;
    while pos + 8 <= head.len() {
        let (start, end) = (pos + 8, pos + 8 + be(&head[pos..pos + 4]));
        if end + 4 > head.len() {
            break;
        }
        let chunk = &head[start..end];
        match &head[pos + 4..pos + 8] {
            b"IHDR" if chunk.len() >= 8 => set_size(meta, be(&chunk[..4]), be(&chunk[4..8])),
            b"eXIf" => meta.extend(parse_tiff(strip_exif_header(chunk))),
            b"tEXt" => {
                if let Some(split) = chunk.iter().position(|b| *b == 0) {
                    let key: String = chunk[..split].iter().map(|b| char::from(*b)).collect();
                    let value = String::from_utf8_lossy(&chunk[split + 1..])
                        .trim()
                        .to_owned();
                    if !key.trim().is_empty() && !value.is_empty() {
                        meta.entry(key.trim()).or_insert(value.into());
                    }
                }
            }
            b"IEND" => break,
            _ => {}
        }
        pos = end + 4;
    }
}

fn read_webp(head: &[u8], meta: &mut Meta) {
    let mut pos = 12;
    while pos + 8 <= head.len() {
        let size = u32::from_le_bytes([head[pos + 4], head[pos + 5], head[pos + 6], head[pos + 7]]);
        let (start, end) = (pos + 8, pos + 8 + size as usize);
        if end > head.len() {
            break;
        }
        if &head[pos..pos + 4] == b"EXIF" {
            meta.extend(parse_tiff(strip_exif_header(&head[start..end])));
            break;
        }
        pos = end + size as usize % 2;
    }
}

/// Read EXIF metadata from the first 2 MiB of an image. Empty if there is none.
pub fn read(path: &Path) -> Meta {
    let mut head = Vec::new();
    let file = File::open(path).and_then(|f| f.take(2 * 1024 * 1024).read_to_end(&mut head));
    let mut meta = Meta::new();
    if file.is_err() || head.len() < 12 {
        return meta;
    }
    if head.starts_with(b"II*\0") || head.starts_with(b"MM\0*") {
        meta = parse_tiff(&head);
    } else if head.starts_with(b"\xff\xd8") {
        read_jpeg(&head, &mut meta);
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        read_png(&head, &mut meta);
    } else if head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        read_webp(&head, &mut meta);
    }
    finalize_dimensions(&mut meta);
    meta
}

#[cfg(test)]
mod tests {
    use super::general;

    #[test]
    fn numbers_look_like_pythons() {
        let cases = [
            (2.8, 2, "2.8"),
            (16.0, 2, "16"),
            (128.0, 2, "1.3e+02"),
            (0.95, 2, "0.95"),
        ];
        for (x, digits, expected) in cases {
            assert_eq!(general(x, digits), expected);
        }
        assert_eq!(general(1.0 / 3.0, 4), "0.3333");
        assert_eq!(general(0.00001234, 4), "1.234e-05");
        assert_eq!(general(30.0, 4), "30");
    }
}
