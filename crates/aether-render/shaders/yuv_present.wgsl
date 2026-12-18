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
    // > 0.5: Hybrid Build-to-Lossless RGB tile overlay has active refined static tiles.
    btl_enabled: f32,
};

@group(0) @binding(0) var tex_y: texture_2d<f32>;
@group(0) @binding(1) var tex_u: texture_2d<f32>;
@group(0) @binding(2) var tex_v: texture_2d<f32>;
@group(0) @binding(3) var linear_sampler: sampler;
@group(0) @binding(4) var<uniform> params: PresentUniforms;
@group(0) @binding(5) var tex_btl_rgb: texture_2d<f32>;
@group(0) @binding(6) var tex_btl_mask: texture_2d<f32>;
// Dedicated bilinear sampler always used for half-resolution 4:2:0 Cb/Cr chroma planes even
// when 1:1 luma binds `sampler_nearest`, eliminating 2x2 chroma stair-step jaggies on text.
@group(0) @binding(7) var chroma_sampler: sampler;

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
    if (ratio > 1.05) {
        // Exact 4-tap bilinear area integration: at ratio >= 2.0 (`sub = 0.5`), 4 hardware
        // bilinear taps placed at `+-0.25 * foot_uv` integrate the exact pixel footprint without
        // the 5x5 over-blur of a 16-tap bilinear grid; as ratio -> 1.0, taps converge smoothly to
        // exact 1:1 texel centers so 1px ClearType / CJK / terminal strokes stay razor-sharp.
        let sub = select(clamp((ratio - 1.0) / ratio, 0.0, 0.5), 0.5, ratio >= 2.0);
        let dx = 0.25 * sub * foot_uv.x;
        let dy = 0.25 * sub * foot_uv.y;
        let a = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(-dx, -dy), 0.0).r;
        let b = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(dx, -dy), 0.0).r;
        let c = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(-dx, dy), 0.0).r;
        let d = textureSampleLevel(tex_y, linear_sampler, uv + vec2<f32>(dx, dy), 0.0).r;
        return (a + b + c + d) * 0.25;
    }
    return textureSampleLevel(tex_y, linear_sampler, uv, 0.0).r;
}

// AMD FidelityFX FSR 1.0 EASU (Edge-Adaptive Spatial Upsampling) helpers.
// Uses a 12-tap oriented elliptical Lanczos2 kernel on luma with strict [min4, max4] anti-ringing
// clamping so half-resolution (0.5x / 0.67x) motion frames reconstruct razor-sharp UI borders,
// diagonal lines, and icons in a single pass with zero extra render targets or thin-line erosion.
fn fsr_easu_quad(
    w: f32,
    l_a: f32,
    l_b: f32,
    l_c: f32,
    l_d: f32,
    l_e: f32,
) -> vec3<f32> {
    let dc = l_d - l_c;
    let cb = l_c - l_b;
    let len_x = max(abs(dc), abs(cb));
    let inv_x = select(0.0, 1.0 / len_x, len_x > 1e-5);
    let dir_x = l_d - l_b;
    let lx = clamp(abs(dir_x) * inv_x, 0.0, 1.0);

    let ec = l_e - l_c;
    let ca = l_c - l_a;
    let len_y = max(abs(ec), abs(ca));
    let inv_y = select(0.0, 1.0 / len_y, len_y > 1e-5);
    let dir_y = l_e - l_a;
    let ly = clamp(abs(dir_y) * inv_y, 0.0, 1.0);

    return vec3<f32>(dir_x * w, dir_y * w, (lx * lx + ly * ly) * w);
}

fn fsr_easu_tap(
    off: vec2<f32>,
    dir: vec2<f32>,
    len2: vec2<f32>,
    lob: f32,
    clp: f32,
    c: f32,
) -> vec2<f32> {
    let v = vec2<f32>(
        off.x * dir.x + off.y * dir.y,
        off.x * (-dir.y) + off.y * dir.x,
    );
    let vs = v * len2;
    let d2 = min(dot(vs, vs), clp);
    let w_b = 0.4 * d2 - 1.0;
    let w_a = lob * d2 - 1.0;
    let w = (1.5625 * (w_b * w_b) - 0.5625) * (w_a * w_a);
    return vec2<f32>(c * w, w);
}

fn sample_y_fsr1_easu(uv: vec2<f32>, tex_size: vec2<f32>) -> f32 {
    let inv_size = vec2<f32>(1.0, 1.0) / tex_size;
    let pp_full = uv * tex_size - vec2<f32>(0.5, 0.5);
    let fp = floor(pp_full);
    let pp = pp_full - fp;
    let base_uv = (fp + vec2<f32>(0.5, 0.5)) * inv_size;
    let sx = inv_size.x;
    let sy = inv_size.y;
    let sx2 = sx * 2.0;
    let sy2 = sy * 2.0;
    let bx = base_uv.x;
    let by = base_uv.y;

    // 12-tap cross footprint (pre-scaled UV coordinates save 36 ALU ops/pixel at 4K):
    //       b  c
    //    e  f  g  h
    //    i  j  k  l
    //       n  o
    let b_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx, by - sy), 0.0).r;
    let c_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx, by - sy), 0.0).r;
    let e_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx - sx, by), 0.0).r;
    let f_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx, by), 0.0).r;
    let g_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx, by), 0.0).r;
    let h_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx2, by), 0.0).r;
    let i_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx - sx, by + sy), 0.0).r;
    let j_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx, by + sy), 0.0).r;
    let k_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx, by + sy), 0.0).r;
    let l_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx2, by + sy), 0.0).r;
    let n_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx, by + sy2), 0.0).r;
    let o_s = textureSampleLevel(tex_y, linear_sampler, vec2<f32>(bx + sx, by + sy2), 0.0).r;

    let q_f = fsr_easu_quad((1.0 - pp.x) * (1.0 - pp.y), b_s, e_s, f_s, g_s, j_s);
    let q_g = fsr_easu_quad(pp.x * (1.0 - pp.y), c_s, f_s, g_s, h_s, k_s);
    let q_j = fsr_easu_quad((1.0 - pp.x) * pp.y, f_s, i_s, j_s, k_s, n_s);
    let q_k = fsr_easu_quad(pp.x * pp.y, g_s, j_s, k_s, l_s, o_s);
    let q = q_f + q_g + q_j + q_k;

    let dir_raw = q.xy;
    let dir2 = dot(dir_raw, dir_raw);
    let dir = select(
        dir_raw * inverseSqrt(max(dir2, 1e-6)),
        vec2<f32>(1.0, 0.0),
        dir2 < 1e-6,
    );
    var len = q.z * 0.5;
    len = len * len;
    let stretch = 1.0 / max(abs(dir.x), abs(dir.y));
    let len2 = vec2<f32>(1.0 + (stretch - 1.0) * len, 1.0 - 0.5 * len);
    let lob = 0.5 + (0.21 - 0.5) * len;
    let clp = 1.0 / lob;

    var acc = vec2<f32>(0.0, 0.0);
    acc = acc + fsr_easu_tap(vec2<f32>(0.0, -1.0) - pp, dir, len2, lob, clp, b_s);
    acc = acc + fsr_easu_tap(vec2<f32>(1.0, -1.0) - pp, dir, len2, lob, clp, c_s);
    acc = acc + fsr_easu_tap(vec2<f32>(-1.0, 0.0) - pp, dir, len2, lob, clp, e_s);
    acc = acc + fsr_easu_tap(vec2<f32>(0.0, 0.0) - pp, dir, len2, lob, clp, f_s);
    acc = acc + fsr_easu_tap(vec2<f32>(1.0, 0.0) - pp, dir, len2, lob, clp, g_s);
    acc = acc + fsr_easu_tap(vec2<f32>(2.0, 0.0) - pp, dir, len2, lob, clp, h_s);
    acc = acc + fsr_easu_tap(vec2<f32>(-1.0, 1.0) - pp, dir, len2, lob, clp, i_s);
    acc = acc + fsr_easu_tap(vec2<f32>(0.0, 1.0) - pp, dir, len2, lob, clp, j_s);
    acc = acc + fsr_easu_tap(vec2<f32>(1.0, 1.0) - pp, dir, len2, lob, clp, k_s);
    acc = acc + fsr_easu_tap(vec2<f32>(2.0, 1.0) - pp, dir, len2, lob, clp, l_s);
    acc = acc + fsr_easu_tap(vec2<f32>(0.0, 2.0) - pp, dir, len2, lob, clp, n_s);
    acc = acc + fsr_easu_tap(vec2<f32>(1.0, 2.0) - pp, dir, len2, lob, clp, o_s);

    let min4 = min(min(f_s, g_s), min(j_s, k_s));
    let max4 = max(max(f_s, g_s), max(j_s, k_s));
    return clamp(acc.x / max(acc.y, 1e-5), min4, max4);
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
    let uv_s = textureSampleLevel(tex_u, chroma_sampler, p, 0.0);
    let v_p = textureSampleLevel(tex_v, chroma_sampler, p, 0.0).r;
    return vec2<f32>(uv_s.r, select(v_p, uv_s.g, is_nv12));
}

fn sample_uv_area(uv: vec2<f32>, foot_uv: vec2<f32>, ratio: f32, is_nv12: bool) -> vec2<f32> {
    if (ratio > 1.5) {
        let sub = clamp((ratio - 1.0) / ratio, 0.0, 0.5);
        let dx = 0.25 * sub * foot_uv.x;
        let dy = 0.25 * sub * foot_uv.y;
        let a = sample_uv_raw(uv + vec2<f32>(-dx, -dy), is_nv12);
        let b = sample_uv_raw(uv + vec2<f32>(dx, -dy), is_nv12);
        let c = sample_uv_raw(uv + vec2<f32>(-dx, dy), is_nv12);
        let d = sample_uv_raw(uv + vec2<f32>(dx, dy), is_nv12);
        return (a + b + c + d) * 0.25;
    }
    return sample_uv_raw(uv, is_nv12);
}

fn sample_btl_rgb_area(
    uv: vec2<f32>,
    foot_uv: vec2<f32>,
    ratio: f32,
    tile_coord: vec2<i32>,
    tex_size: vec2<f32>,
) -> vec3<f32> {
    if (ratio > 1.05) {
        let sub = select(clamp((ratio - 1.0) / ratio, 0.0, 0.5), 0.5, ratio >= 2.0);
        let dx = 0.25 * sub * foot_uv.x;
        let dy = 0.25 * sub * foot_uv.y;
        let tc = vec2<f32>(tile_coord);
        let tile_min = (tc * 64.0 + vec2<f32>(0.5)) / tex_size;
        let tile_max = (min((tc + vec2<f32>(1.0)) * 64.0, tex_size) - vec2<f32>(0.5)) / tex_size;
        let a = textureSampleLevel(tex_btl_rgb, chroma_sampler, clamp(uv + vec2<f32>(-dx, -dy), tile_min, tile_max), 0.0).rgb;
        let b = textureSampleLevel(tex_btl_rgb, chroma_sampler, clamp(uv + vec2<f32>(dx, -dy), tile_min, tile_max), 0.0).rgb;
        let c = textureSampleLevel(tex_btl_rgb, chroma_sampler, clamp(uv + vec2<f32>(-dx, dy), tile_min, tile_max), 0.0).rgb;
        let d = textureSampleLevel(tex_btl_rgb, chroma_sampler, clamp(uv + vec2<f32>(dx, dy), tile_min, tile_max), 0.0).rgb;
        return (a + b + c + d) * 0.25;
    }
    return textureSampleLevel(tex_btl_rgb, linear_sampler, uv, 0.0).rgb;
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    if (in.uv.x < 0.0 || in.uv.x > 1.0 || in.uv.y < 0.0 || in.uv.y > 1.0) {
        return vec4<f32>(0.945, 0.961, 0.976, 1.0);
    }

    let tex_size = vec2<f32>(textureDimensions(tex_y));
    let ratio = max(params.texels_per_px_x, params.texels_per_px_y);
    let foot_uv = vec2<f32>(params.texels_per_px_x, params.texels_per_px_y) / tex_size;

    // Hybrid Build-to-Lossless: for every settled 64x64 tile with valid lossless RGB overlay,
    // sample true bit-exact RGB8888 directly (bypassing 4:2:0 chroma subsampling & DCT artifacts).
    if (params.btl_enabled > 0.5) {
        let mask_dims = vec2<f32>(textureDimensions(tex_btl_mask));
        let tile_coord = vec2<i32>(clamp(
            floor(in.uv * tex_size / 64.0),
            vec2<f32>(0.0),
            max(mask_dims - vec2<f32>(1.0), vec2<f32>(0.0)),
        ));
        if (textureLoad(tex_btl_mask, tile_coord, 0).r > 0.5) {
            return vec4<f32>(sample_btl_rgb_area(in.uv, foot_uv, ratio, tile_coord, tex_size), 1.0);
        }
    }

    let upscaling = params.catmull_upscale > 0.5 && ratio < 0.99;
    var y_base: f32;
    if (upscaling) {
        y_base = sample_y_fsr1_easu(in.uv, tex_size);
    } else {
        y_base = sample_y_area(in.uv, foot_uv, ratio);
    }
    let chroma = sample_uv_area(in.uv, foot_uv, ratio, params.color_mode >= 3u);
    let u_raw = chroma.x;
    let v_raw = chroma.y;

    var y_val = y_base;
    var cas_amt: f32 = 0.0;
    let one_texel = vec2<f32>(1.0, 1.0) / tex_size;
    var cas_step = one_texel;
    if (ratio > 1.05 && params.sharpen > 0.001) {
        cas_amt = clamp(params.sharpen, 0.0, 0.55);
        cas_step = max(foot_uv * 0.38, one_texel);
    } else if (ratio <= 1.05 && params.cas_strength > 0.001) {
        cas_amt = clamp(params.cas_strength, 0.0, 1.0);
        if (upscaling) {
            cas_step = one_texel * clamp(ratio, 0.5, 1.0);
        }
    }
    if (cas_amt > 0.001) {
        // Single-pass 5-tap FidelityFX RCAS/CAS (luma only) with strict zero-overshoot
        // `[raw_mn, raw_mx]` clamping so text & upscaled motion edges stay crisp without halos.
        let n = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, -cas_step.y), 0.0).r;
        let s = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, cas_step.y), 0.0).r;
        let e = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(cas_step.x, 0.0), 0.0).r;
        let w = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(-cas_step.x, 0.0), 0.0).r;

        let nn = nominal_luma(n);
        let ns = nominal_luma(s);
        let ne = nominal_luma(e);
        let nw = nominal_luma(w);
        let nc = nominal_luma(y_base);
        let mn = min(min(min(nn, ns), min(ne, nw)), nc);
        let mx = max(max(max(nn, ns), max(ne, nw)), nc);
        let amp = sqrt(clamp(min(mn, 1.0 - mx) / max(mx, 1e-4), 0.0, 1.0));
        let peak = -1.0 / mix(8.0, 4.4, clamp(cas_amt, 0.0, 1.0));
        let wgt = amp * peak;
        let sharp = (wgt * (n + s + e + w) + y_base) / (1.0 + 4.0 * wgt);
        let raw_mn = min(min(min(n, s), min(e, w)), y_base);
        let raw_mx = max(max(max(n, s), max(e, w)), y_base);
        let max_delta = select(0.11, 0.15, upscaling);
        y_val = clamp(
            y_base + clamp(sharp - y_base, -max_delta, max_delta),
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
