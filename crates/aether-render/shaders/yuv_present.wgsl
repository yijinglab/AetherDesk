// crates/aether-render/shaders/yuv_present.wgsl
// Full-screen single-triangle presenter supporting:
// - Dual-plane NV12 (`R8Unorm` Y + `Rg8Unorm` interleaved UV, BT.601 & BT.709 Studio)
// - Tri-plane I420 (`R8Unorm` Y/U/V, BT.601 & BT.709 Studio)
// - Tri-plane YUV444 (`R8Unorm` Y/U/V, BT.709 Full)
// - Optional luma contrast-adaptive sharpening (`params.sharpen > 0.0`) for crisp downscaling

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
    _pad2: f32,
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

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    if (in.uv.x < 0.0 || in.uv.x > 1.0 || in.uv.y < 0.0 || in.uv.y > 1.0) {
        return vec4<f32>(0.051, 0.067, 0.090, 1.0);
    }

    let y_raw = textureSample(tex_y, linear_sampler, in.uv).r;
    let uv_sample = textureSample(tex_u, linear_sampler, in.uv);
    let v_planar = textureSample(tex_v, linear_sampler, in.uv).r;
    let u_raw = uv_sample.r;
    let v_raw = select(v_planar, uv_sample.g, params.color_mode >= 3u);

    var y_val = y_raw;
    if (params.sharpen > 0.0) {
        let step = 1.0 / vec2<f32>(textureDimensions(tex_y));
        let n = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, -step.y), 0.0).r;
        let s = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(0.0, step.y), 0.0).r;
        let e = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(step.x, 0.0), 0.0).r;
        let w = textureSampleLevel(tex_y, linear_sampler, in.uv + vec2<f32>(-step.x, 0.0), 0.0).r;
        let blur = (n + s + e + w) * 0.25;
        let delta = clamp(y_raw - blur, -0.15, 0.15);
        y_val = clamp(y_raw + params.sharpen * delta, 0.0, 1.0);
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
