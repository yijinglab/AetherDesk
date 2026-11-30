// crates/aether-render/shaders/yuv_present.wgsl
// Full-screen single-triangle BT.709 NV12 & YUV444 presenter with aspect-ratio letterboxing.

struct VertexOutput {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) uv: vec2<f32>,
};

struct PresentUniforms {
    // 1u = NV12 Full Range, 2u = YUV444 Full Range
    color_mode: u32,
    scale_x: f32,
    scale_y: f32,
    _pad: u32,
};

@group(0) @binding(0) var tex_y: texture_2d<f32>;
@group(0) @binding(1) var tex_uv_or_u: texture_2d<f32>;
@group(0) @binding(2) var tex_v: texture_2d<f32>;
@group(0) @binding(3) var linear_sampler: sampler;
@group(0) @binding(4) var<uniform> params: PresentUniforms;

@vertex
fn vs_main(@builtin(vertex_index) vert_idx: u32) -> VertexOutput {
    let x = f32((vert_idx << 1u) & 2u);
    let y = f32(vert_idx & 2u);
    var out: VertexOutput;
    out.clip_pos = vec4<f32>(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    // Map normalized screen UV into aspect-preserved video UV centered at (0.5, 0.5)
    let centered = (vec2<f32>(x, y) - vec2<f32>(0.5, 0.5)) / vec2<f32>(params.scale_x, params.scale_y);
    out.uv = centered + vec2<f32>(0.5, 0.5);
    return out;
}

fn bt709_full_to_rgb(y_val: f32, u_val: f32, v_val: f32) -> vec3<f32> {
    let cb = u_val - 0.5;
    let cr = v_val - 0.5;
    let r = y_val + 1.5748 * cr;
    let g = y_val - 0.1873 * cb - 0.4681 * cr;
    let b = y_val + 1.8556 * cb;
    return clamp(vec3<f32>(r, g, b), vec3<f32>(0.0), vec3<f32>(1.0));
}

@fragment
fn fs_main(in: VertexOutput) -> @location(0) vec4<f32> {
    if (in.uv.x < 0.0 || in.uv.x > 1.0 || in.uv.y < 0.0 || in.uv.y > 1.0) {
        return vec4<f32>(0.05, 0.06, 0.08, 1.0);
    }

    let y_sample = textureSample(tex_y, linear_sampler, in.uv).r;
    if (params.color_mode == 2u) {
        let u_sample = textureSample(tex_uv_or_u, linear_sampler, in.uv).r;
        let v_sample = textureSample(tex_v, linear_sampler, in.uv).r;
        return vec4<f32>(bt709_full_to_rgb(y_sample, u_sample, v_sample), 1.0);
    } else {
        let uv_sample = textureSample(tex_uv_or_u, linear_sampler, in.uv).rg;
        return vec4<f32>(bt709_full_to_rgb(y_sample, uv_sample.r, uv_sample.g), 1.0);
    }
}
