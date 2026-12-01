// crates/aether-render/shaders/yuv_present.wgsl
// Full-screen single-triangle tri-plane I420 (BT.601 Limited) & YUV444 (BT.709 Full) presenter.

struct VertexOutput {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

struct PresentUniforms {
    // 0u = I420 Limited Range (OpenH264), 2u = YUV444 Full Range (BT.709)
    color_mode: u32,
    _pad0: u32,
    // Top-left corner and size of the remote picture as fractions of the surface.
    origin_x: f32,
    origin_y: f32,
    size_x: f32,
    size_y: f32,
    _pad1: u32,
    _pad2: u32,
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
    let u_raw = textureSample(tex_u, linear_sampler, in.uv).r;
    let v_raw = textureSample(tex_v, linear_sampler, in.uv).r;

    if (params.color_mode == 2u) {
        let cb = u_raw - 0.5;
        let cr = v_raw - 0.5;
        let r = y_raw + 1.5748 * cr;
        let g = y_raw - 0.1873 * cb - 0.4681 * cr;
        let b = y_raw + 1.8556 * cb;
        return vec4<f32>(clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    } else {
        // OpenH264 I420 Limited Range (Y: 16..235, UV: 16..240)
        let y = (y_raw - (16.0 / 255.0)) * (255.0 / 219.0);
        let cb = (u_raw - (128.0 / 255.0)) * (255.0 / 224.0);
        let cr = (v_raw - (128.0 / 255.0)) * (255.0 / 224.0);
        let r = y + 1.402 * cr;
        let g = y - 0.344136 * cb - 0.714136 * cr;
        let b = y + 1.772 * cb;
        return vec4<f32>(clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    }
}
