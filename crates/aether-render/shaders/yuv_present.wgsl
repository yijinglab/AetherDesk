// crates/aether-render/shaders/yuv_present.wgsl
// Full-screen single-triangle presenter supporting:
// - Dual-plane NV12 (`R8Unorm` Y + `Rg8Unorm` interleaved UV, BT.601 & BT.709 Studio)
// - Tri-plane I420 (`R8Unorm` Y/U/V, BT.601 & BT.709 Studio)
// - Tri-plane YUV444 (`R8Unorm` Y/U/V, BT.709 Full)
// - Optional footprint-aware 2x2 / 4x4 supersampled area downscaling + output-scale CAS sharpening

struct VertexOutput {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

struct PresentUniforms {
    // 0u = I420 BT.601 Studio, 1u = I420 BT.709 Studio, 2u = YUV444 BT.709 Full,
    // 3u = NV12 BT.601 Studio (`tex_u` is Rg8Unorm UV), 4u = NV12 BT.709 Studio (`tex_u` is Rg8Unorm UV)
    color_mode: u32,
    _pad0: u32,
    // Top-left corner and size of the remote picture as fractions of the surface.
    origin_x: f32,
    origin_y: f32,
    size_x: f32,
    size_y: f32,
    sharpen: f32,
    texels_per_px_x: f32,
    texels_per_px_y: f32,
    // Contrast-adaptive sharpening strength (0 disables) used when the picture is shown at
    // 1:1 or magnified; compensates for the softness a low-bitrate encode leaves behind.
    cas_strength: f32,
    // > 0.5: magnified through a Catmull-Rom bicubic kernel instead of plain bilinear.
    catmull_upscale: f32,
    _pad4: f32,
};

@group(0) @binding(0) var tex_y: texture_2d<f32>;
@group(0) @binding(1) var tex_u: texture_2d<f32>;
@group(0) @binding(2) var tex_v: texture_2d<f32>;
@group(0) @binding(3) var linear_sampler: sampler;
@group(0) @binding(4) var<uniform> params: PresentUniforms;

@vertex
fn vs_main(@builtin(vertex_index) vert_idx: u32) -> VertexOutput {
    let x = f32((vert_idx << 1u) & 2u);
    let y = f32(vert_idx & 2u);
    var out: VertexOutput;
    out.clip_pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    // (x, y) is the normalized surface position (0,0 top-left .. 1,1 bottom-right).
    out.uv = (vec2<f32>(x, y) - vec2<f32>(params.origin_x, params.origin_y))
        / vec2<f32>(params.size_x, params.size_y);
    return out;
}

fn sample_y_area(uv: vec2<f32>, foot_uv: vec2<f32>, ratio: f32) -> f32 {
    if (ratio > 2.2) {
        var acc: f32 = 0.0;
        for (var iy: i32 = 0; iy < 4; iy = iy + 1) {
            let oy = (f32(iy) - 1.5) * 0.25 * foot_uv.y;
            for (var ix: i32 = 0; ix < 4; ix = ix + 1) {
                let ox = (f32(ix) - 1.5) * 0.25 * foot_uv.x;
                acc = acc + textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(ox, oy), 0.0).r;
            }
        }
        return acc * 0.0625;
    }
    if (ratio > 1.15) {
        // 9-tap sharp footprint-weighted reconstruction: preserves 1px CJK/code strokes far
        // better than a flat 4-tap box average when fitting 4K/2K desktops onto 1080p/1440p screens.
        let dx = 0.36 * foot_uv.x;
        let dy = 0.36 * foot_uv.y;
        let c = textureSampleLevel(tex_y, linear_sampler, uv, 0.0).r;
        let n = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(0.0, -dy), 0.0).r;
        let s = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(0.0, dy), 0.0).r;
        let e = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(dx, 0.0), 0.0).r;
        let w = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(-dx, 0.0), 0.0).r;
        let nw = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(-dx, -dy), 0.0).r;
        let ne = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(dx, -dy), 0.0).r;
        let sw = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(-dx, dy), 0.0).r;
        let se = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(dx, dy), 0.0).r;
        return c * 0.42 + (n + s + e + w) * 0.115 + (nw + ne + sw + se) * 0.03;
    }
    return textureSampleLevel(tex_y, linear_sampler, uv, 0.0).r;
}

// Catmull-Rom bicubic luma sample using 9 bilinear taps (the classic "fast bicubic" form).
// Sharper than bilinear when the picture is magnified; the caller clamps ringing.
fn sample_y_catmull(uv: vec2<f32>, tex_size: vec2<f32>) -> f32 {
    let pos = uv * tex_size;
    let center = floor(pos - vec2<f32>(0.5)) + vec2<f32>(0.5);
    let f = pos - center;
    let f2 = f * f;
    let f3 = f2 * f;
    let w0 = f2 - 0.5 * (f3 + f);
    let w1 = 1.5 * f3 - 2.5 * f2 + vec2<f32>(1.0);
    let w3 = 0.5 * (f3 - f2);
    let w2 = vec2<f32>(1.0) - w0 - w1 - w3;
    let w12 = w1 + w2;
    let t0 = (center - vec2<f32>(1.0)) / tex_size;
    let t3 = (center + vec2<f32>(2.0)) / tex_size;
    let t12 = (center + w2 / w12) / tex_size;

    var acc: f32 = 0.0;
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t0.x, t0.y), 0.0).r * (w0.x * w0.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t12.x, t0.y), 0.0).r * (w12.x * w0.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t3.x, t0.y), 0.0).r * (w3.x * w0.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t0.x, t12.y), 0.0).r * (w0.x * w12.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t12.x, t12.y), 0.0).r * (w12.x * w12.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t3.x, t12.y), 0.0).r * (w3.x * w12.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t0.x, t3.y), 0.0).r * (w0.x * w3.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t12.x, t3.y), 0.0).r * (w12.x * w3.y);
    acc = acc + textureSampleLevel(tex_y, linear_sampler, vec2<f32>(t3.x, t3.y), 0.0).r * (w3.x * w3.y);
    return clamp(acc, 0.0, 1.0);
}

// Maps stored luma to 0..1 over the nominal range so the CAS headroom test is not skewed
// by the 16..235 studio swing.
fn nominal_luma(v: f32) -> f32 {
    if (params.color_mode == 2u) {
        return v;
    }
    return clamp((v - (16.0 / 255.0)) * (255.0 / 219.0), 0.0, 1.0);
}

fn sample_uv_raw(p: vec2<f32>, is_nv12: bool) -> vec2<f32> {
    let uv_s = textureSampleLevel(tex_u, linear_sampler, p, 0.0);
    let v_p = textureSampleLevel(tex_v, linear_sampler, p, 0.0).r;
    return vec2<f32>(uv_s.r, select(v_p, uv_s.g, is_nv12));
}

// Left-cosited (BT.709 / H.264 / HEVC MPEG-2) 4:2:0 Catmull-Rom bicubic chroma upsampling
// with neighborhood anti-ringing clamp: eliminates horizontal chroma phase shift and bilinear
// color bleeding around colored IDE syntax text and ClearType subpixels.
fn sample_uv_catmull_420(uv: vec2<f32>, is_nv12: bool) -> vec2<f32> {
    let uv_size = vec2<f32>(textureDimensions(tex_u));
    let uv_aligned = vec2<f32>(clamp(uv.x + 0.25 / uv_size.x, 0.0, 1.0), uv.y);
    let pos = uv_aligned * uv_size;
    let center = floor(pos - vec2<f32>(0.5)) + vec2<f32>(0.5);
    let f = pos - center;
    let f2 = f * f;
    let f3 = f2 * f;
    let w0 = f2 - 0.5 * (f3 + f);
    let w1 = 1.5 * f3 - 2.5 * f2 + vec2<f32>(1.0);
    let w3 = 0.5 * (f3 - f2);
    let w2 = vec2<f32>(1.0) - w0 - w1 - w3;
    let w12 = w1 + w2;
    let t0 = (center - vec2<f32>(1.0)) / uv_size;
    let t3 = (center + vec2<f32>(2.0)) / uv_size;
    let t12 = (center + w2 / w12) / uv_size;

    let s00 = sample_uv_raw(vec2<f32>(t0.x, t0.y), is_nv12);
    let s10 = sample_uv_raw(vec2<f32>(t12.x, t0.y), is_nv12);
    let s20 = sample_uv_raw(vec2<f32>(t3.x, t0.y), is_nv12);
    let s01 = sample_uv_raw(vec2<f32>(t0.x, t12.y), is_nv12);
    let s11 = sample_uv_raw(vec2<f32>(t12.x, t12.y), is_nv12);
    let s21 = sample_uv_raw(vec2<f32>(t3.x, t12.y), is_nv12);
    let s02 = sample_uv_raw(vec2<f32>(t0.x, t3.y), is_nv12);
    let s12 = sample_uv_raw(vec2<f32>(t12.x, t3.y), is_nv12);
    let s22 = sample_uv_raw(vec2<f32>(t3.x, t3.y), is_nv12);

    let acc = s00 * (w0.x * w0.y)
        + s10 * (w12.x * w0.y)
        + s20 * (w3.x * w0.y)
        + s01 * (w0.x * w12.y)
        + s11 * (w12.x * w12.y)
        + s21 * (w3.x * w12.y)
        + s02 * (w0.x * w3.y)
        + s12 * (w12.x * w3.y)
        + s22 * (w3.x * w3.y);

    let mn = min(min(min(s10, s01), min(s11, s21)), s12);
    let mx = max(max(max(s10, s01), max(s11, s21)), s12);
    return clamp(acc, mn, mx);
}

fn sample_uv_area(uv: vec2<f32>, foot_uv: vec2<f32>, ratio: f32, is_nv12: bool) -> vec2<f32> {
    if (ratio > 1.5) {
        let dx = 0.25 * foot_uv.x;
        let dy = 0.25 * foot_uv.y;
        var acc = vec2<f32>(0.0, 0.0);
        for (var iy: i32 = 0; iy < 2; iy = iy + 1) {
            let sy = select(-dy, dy, iy == 1);
            for (var ix: i32 = 0; ix < 2; ix = ix + 1) {
                let sx = select(-dx, dx, ix == 1);
                acc = acc + sample_uv_raw(uv + vec2<f32>(sx, sy), is_nv12);
            }
        }
        return acc * 0.25;
    }
    if (params.color_mode != 2u && ratio <= 1.35) {
        return sample_uv_catmull_420(uv, is_nv12);
    }
    return sample_uv_raw(uv, is_nv12);
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    if (in.uv.x < 0.0 || in.uv.x > 1.0 || in.uv.y < 0.0 || in.uv.y > 1.0) {
        return vec4<f32>(0.945, 0.961, 0.976, 1.0);
    }

    let tex_size = vec2<f32>(textureDimensions(tex_y));
    let ratio = max(params.texels_per_px_x, params.texels_per_px_y);
    let foot_uv = vec2<f32>(params.texels_per_px_x, params.texels_per_px_y) / tex_size;

    var y_base = sample_y_area(in.uv, foot_uv, ratio);
    if (params.catmull_upscale > 0.5 && ratio < 0.99) {
        y_base = sample_y_catmull(in.uv, tex_size);
    }
    let chroma = sample_uv_area(in.uv, foot_uv, ratio, params.color_mode >= 3u);
    let u_raw = chroma.x;
    let v_raw = chroma.y;

    var y_val = y_base;
    if (params.sharpen > 0.0 && ratio > 1.15) {
        let cas_ratio = min(ratio, 2.0);
        let step_uv = foot_uv * 0.5;
        let n = sample_y_area(in.uv + vec2<f32>(0.0, -step_uv.y), foot_uv, cas_ratio);
        let s = sample_y_area(in.uv + vec2<f32>(0.0, step_uv.y), foot_uv, cas_ratio);
        let e = sample_y_area(in.uv + vec2<f32>(step_uv.x, 0.0), foot_uv, cas_ratio);
        let w = sample_y_area(in.uv + vec2<f32>(-step_uv.x, 0.0), foot_uv, cas_ratio);
        let blur = (n + s + e + w) * 0.25;
        let raw_mn = min(min(min(n, s), min(e, w)), y_base);
        let raw_mx = max(max(max(n, s), max(e, w)), y_base);
        let delta = clamp(y_base - blur, -0.11, 0.11);
        y_val = clamp(
            y_base + params.sharpen * delta,
            max(0.0, raw_mn - 0.015),
            min(1.0, raw_mx + 0.015),
        );
    } else if (params.cas_strength > 0.0 && ratio <= 1.15) {
        // Contrast-adaptive sharpen (FidelityFX CAS style, luma only) with strict local
        // min/max neighborhood clamping so text strokes gain crispness with zero white/black halos.
        let step_uv = foot_uv;
        let n = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, -step_uv.y), 0.0).r;
        let s = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, step_uv.y), 0.0).r;
        let e = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(step_uv.x, 0.0), 0.0).r;
        let w = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(-step_uv.x, 0.0), 0.0).r;

        let nn = nominal_luma(n);
        let ns = nominal_luma(s);
        let ne = nominal_luma(e);
        let nw = nominal_luma(w);
        let nc = nominal_luma(y_base);
        let mn = min(min(min(nn, ns), min(ne, nw)), nc);
        let mx = max(max(max(nn, ns), max(ne, nw)), nc);
        let amp = sqrt(clamp(min(mn, 1.0 - mx) / max(mx, 1e-4), 0.0, 1.0));
        let peak = -1.0 / mix(8.0, 5.0, clamp(params.cas_strength, 0.0, 1.0));
        let wgt = amp * peak;
        let sharp = (wgt * (n + s + e + w) + y_base) / (1.0 + 4.0 * wgt);
        let raw_mn = min(min(min(n, s), min(e, w)), y_base);
        let raw_mx = max(max(max(n, s), max(e, w)), y_base);
        y_val = clamp(
            y_base + clamp(sharp - y_base, -0.10, 0.10),
            raw_mn,
            raw_mx,
        );
    }

    if (params.color_mode == 2u) {
        // YUV444 BT.709 Full Range (0..255)
        let cb = u_raw - 0.5;
        let cr = v_raw - 0.5;
        let r = y_val + 1.5748 * cr;
        let g = y_val - 0.1873 * cb - 0.4681 * cr;
        let b = y_val + 1.8556 * cb;
        return vec4<f32>(clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    }

    // Studio Limited Range (Y: 16..235, UV: 16..240)
    let y = (y_val - (16.0 / 255.0)) * (255.0 / 219.0);
    let cb = (u_raw - (128.0 / 255.0)) * (255.0 / 224.0);
    let cr = (v_raw - (128.0 / 255.0)) * (255.0 / 224.0);

    if (params.color_mode == 1u || params.color_mode == 4u) {
        // BT.709 Studio (D3D11VideoProcessor GPU NV12)
        let r = y + 1.5748 * cr;
        let g = y - 0.187324 * cb - 0.468124 * cr;
        let b = y + 1.8556 * cb;
        return vec4<f32>(clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    } else {
        // BT.601 Studio (OpenH264 CPU I420/NV12)
        let r = y + 1.402 * cr;
        let g = y - 0.344136 * cb - 0.714136 * cr;
        let b = y + 1.772 * cb;
        return vec4<f32>(clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    }
}
