//! QR helpers: turn the PNG the login service returns into something a
//! terminal can show, and recover the encoded link.

use anyhow::Result;

/// Decode the QR out of `png` and render a dense console form.
///
/// Returns `(content, art)`. `content` is what the QR encodes — for WeChat that
/// is the login link — and is `None` if the decoder could not read the image,
/// in which case `art` is a best-effort pixel rendering.
pub fn console_qr(png: &[u8]) -> Result<(Option<String>, String)> {
    let img = image::load_from_memory(png)?.to_luma8();
    let (w, h) = img.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare(img.clone());
    let grids = prepared.detect_grids();
    if let Some(grid) = grids.first() {
        if let Ok((_meta, content)) = grid.decode() {
            let code = qrcode::QrCode::new(content.as_bytes())?;
            let art = code
                .render::<qrcode::render::unicode::Dense1x2>()
                .quiet_zone(true)
                .build();
            return Ok((Some(content), art));
        }
    }
    Ok((None, pixel_art(&img, w, h)))
}

/// Crude fallback: sample the image onto a fixed grid of half blocks.
fn pixel_art(img: &image::GrayImage, w: u32, h: u32) -> String {
    const COLS: u32 = 49;
    const ROWS: u32 = 98;
    let mut out = String::new();
    for row in (0..ROWS).step_by(2) {
        for col in 0..COLS {
            let sample = |r: u32| {
                let x = (col * w) / COLS;
                let y = (r * h) / ROWS;
                img.get_pixel(x.min(w - 1), y.min(h - 1)).0[0] < 128
            };
            out.push(match (sample(row), sample(row + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_generated_qr() {
        // Build a QR ourselves, encode it as PNG, then run the whole path.
        let code = qrcode::QrCode::new(b"https://login.weixin.qq.com/l/abc").unwrap();
        let img = code.render::<image::Luma<u8>>().min_dimensions(200, 200).build();
        let mut png = Vec::new();
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let (content, art) = console_qr(&png).unwrap();
        assert_eq!(
            content.as_deref(),
            Some("https://login.weixin.qq.com/l/abc")
        );
        assert!(art.lines().count() > 10);
    }
}
