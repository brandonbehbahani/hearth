/* ==========================================================================
   HEARTH — ZERO-DEPENDENCY WEBGL2 HD-2D 3D PERSPECTIVE WILDERNESS ENGINE
   - High-altitude zoomed-out 3D perspective camera (ALT 735, TILT 35°, no horizon)
   - Infinite GPU 3-tier Geometry Clipmap PBR terrain (hearth_ground.webp)
   - True 3D depth-buffered water with caustics, Fresnel & GGX specular glints
   - Downward-looking translucent 3D volumetric clouds + matched terrain shadows
   - Instanced Y-axis 2D diorama billboards (hearth_atlas.webp) in 1 GPU draw call
   - True 3D sagging mesh cables & glowing white optical communication lasers
   - GPU FBO Post-Processing: Tilt-Shift DoF, Bloom, ACES & Curved-Glass CRT
   - Automatically falls back to Canvas 2D (flyover.js) if WebGL2 is unavailable
   100% local vanilla JS + GLSL ES 3.00, zero external CDNs, CSP-strict.
   ========================================================================== */
(function () {
    'use strict';

    const canvas = document.getElementById('hearth-flyover') || document.getElementById('hearth-gl');
    if (!canvas) return;

    const gl = canvas.getContext('webgl2', {
        antialias: false,
        alpha: false,
        powerPreference: 'high-performance',
    });
    if (!gl) {
        // Leave window.__HEARTH_GL_ACTIVE__ falsy so assets/flyover.js boots Canvas 2D fallback seamlessly
        return;
    }

    // Signal to flyover.js & style.css that GPU WebGL2 HD-2D + GPU CRT is active
    window.__HEARTH_GL_ACTIVE__ = true;
    if (document.body) document.body.classList.add('gl-active');

    function readThemeIsDay() {
        return (document.body && document.body.getAttribute('data-theme')) === 'day';
    }
    function readGlitchScale() {
        const g = (document.body && document.body.getAttribute('data-glitch')) || 'corrupted';
        if (g === 'calm') return 0.55;
        if (g === 'balanced') return 0.78;
        return 1.0;
    }

    const state = {
        isDay: readThemeIsDay(),
        crtEnabled: true,
        dofEnabled: true,
        tiltDeg: 35,
        altitude: 950,
        paused: false,
    };
    window.__HEARTH_GL_STATE__ = state;

    // ----------------------------------------------------------------------
    // 1. DETERMINISTIC SHARED WORLD MATH (100% IDENTICAL TO GLSL HEIGHTFIELD)
    // ----------------------------------------------------------------------
    function fract(x) { return x - Math.floor(x); }
    function clamp(x, lo, hi) { return x < lo ? lo : x > hi ? hi : x; }
    function smoothstep(t) { return t * t * (3 - 2 * t); }
    function lerp(a, b, t) { return a + (b - a) * t; }

    function hash2(ix, iz) {
        const p3x = fract(ix * 0.1031);
        const p3y = fract(iz * 0.1031);
        const p3z = p3x;
        const d = p3x * (p3y + 33.33) + p3y * (p3z + 33.33) + p3z * (p3x + 33.33);
        const a = p3x + d, b = p3y + d, c = p3z + d;
        return fract((a + b) * c);
    }

    function vnoise(x, z) {
        const ix = Math.floor(x), iz = Math.floor(z);
        const fx = x - ix, fz = z - iz;
        const ux = fx * fx * (3 - 2 * fx);
        const uz = fz * fz * (3 - 2 * fz);
        const a = hash2(ix, iz);
        const b = hash2(ix + 1, iz);
        const c = hash2(ix, iz + 1);
        const d = hash2(ix + 1, iz + 1);
        return a + (b - a) * ux + (c - a) * uz + (a - b - c + d) * ux * uz;
    }

    function fbm3(x, z) {
        let v = 0, amp = 0.5, freq = 1;
        for (let i = 0; i < 3; i++) {
            v += amp * vnoise(x * freq, z * freq);
            freq *= 2.03;
            amp *= 0.5;
        }
        return v / 0.875;
    }

    function fbm2(x, z) {
        return (0.5 * vnoise(x, z) + 0.25 * vnoise(x * 2.03, z * 2.03)) / 0.75;
    }

    function sampleTerrainJS(wx, wz) {
        const sx = wx * 0.00145;
        const sz = wz * 0.00145;
        const elev = fbm3(sx + 14.2, sz + 7.6);
        const moist = fbm2(sx * 0.78 + 87.5, sz * 0.78 - 31.2);
        const rw = vnoise(sx * 0.65 - 19.3, sz * 0.65 + 41.7) * 0.25;
        const rRaw = Math.abs(fbm2(sx * 0.80 + rw - 42.1, sz * 0.80 + 19.8) - 0.5);
        const river = rRaw < 0.042 ? smoothstep((0.042 - rRaw) / 0.042) : 0.0;
        let h = clamp(elev - river * 0.37, 0.0, 1.0);
        if (h > 0.52) {
            const rw2 = smoothstep(clamp((h - 0.52) / 0.20, 0.0, 1.0));
            const r1 = 1.0 - Math.abs(vnoise(sx * 3.8 + 5.1, sz * 3.8 - 8.3) * 2.0 - 1.0);
            const r2 = 1.0 - Math.abs(vnoise(sx * 7.6 - 3.4, sz * 7.6 + 6.2) * 2.0 - 1.0);
            h = clamp(h + (r1 * r1 * 0.105 + r2 * r2 * 0.035 - 0.025) * rw2, 0.0, 1.0);
        }
        let y;
        if (h < 0.365) {
            y = -24.0 * ((0.365 - h) / 0.365);
        } else {
            const lh = (h - 0.365) / 0.635;
            y = lh * 56.0 + Math.pow(lh, 2.35) * 128.0;
        }
        return { y, h01: h, moist, river };
    }

    function terrainYJS(wx, wz) {
        return sampleTerrainJS(wx, wz).y;
    }

    // ----------------------------------------------------------------------
    // 2. TINY ZERO-DEPENDENCY 4x4 MATRIX MATH
    // ----------------------------------------------------------------------
    function mat4Perspective(fovRad, aspect, near, far) {
        const f = 1.0 / Math.tan(fovRad * 0.5);
        const nf = 1.0 / (near - far);
        const out = new Float32Array(16);
        out[0] = f / aspect;
        out[5] = f;
        out[10] = (far + near) * nf;
        out[11] = -1.0;
        out[14] = (2.0 * far * near) * nf;
        return out;
    }

    function mat4LookAt(ex, ey, ez, tx, ty, tz, ux, uy, uz) {
        let zx = ex - tx, zy = ey - ty, zz = ez - tz;
        let len = Math.hypot(zx, zy, zz) || 1;
        zx /= len; zy /= len; zz /= len;
        let xx = uy * zz - uz * zy;
        let xy = uz * zx - ux * zz;
        let xz = ux * zy - uy * zx;
        len = Math.hypot(xx, xy, xz) || 1;
        xx /= len; xy /= len; xz /= len;
        const yx = zy * xz - zz * xy;
        const yy = zz * xx - zx * xz;
        const yz = zx * xy - zy * xx;
        const out = new Float32Array(16);
        out[0] = xx; out[4] = xy; out[8] = xz;  out[12] = -(xx * ex + xy * ey + xz * ez);
        out[1] = yx; out[5] = yy; out[9] = yz;  out[13] = -(yx * ex + yy * ey + yz * ez);
        out[2] = zx; out[6] = zy; out[10] = zz; out[14] = -(zx * ex + zy * ey + zz * ez);
        out[3] = 0;  out[7] = 0;  out[11] = 0;  out[15] = 1;
        return { mat: out, right: [xx, xy, xz], up: [yx, yy, yz], fwd: [-zx, -zy, -zz] };
    }

    function mat4Mul(a, b) {
        const out = new Float32Array(16);
        for (let c = 0; c < 4; c++) {
            const b0 = b[c * 4], b1 = b[c * 4 + 1], b2 = b[c * 4 + 2], b3 = b[c * 4 + 3];
            out[c * 4]     = a[0] * b0 + a[4] * b1 + a[8]  * b2 + a[12] * b3;
            out[c * 4 + 1] = a[1] * b0 + a[5] * b1 + a[9]  * b2 + a[13] * b3;
            out[c * 4 + 2] = a[2] * b0 + a[6] * b1 + a[10] * b2 + a[14] * b3;
            out[c * 4 + 3] = a[3] * b0 + a[7] * b1 + a[11] * b2 + a[15] * b3;
        }
        return out;
    }

    function mat4Invert(m) {
        const inv = new Float32Array(16);
        inv[0] = m[5]*m[10]*m[15] - m[5]*m[11]*m[14] - m[9]*m[6]*m[15] + m[9]*m[7]*m[14] + m[13]*m[6]*m[11] - m[13]*m[7]*m[10];
        inv[4] = -m[4]*m[10]*m[15] + m[4]*m[11]*m[14] + m[8]*m[6]*m[15] - m[8]*m[7]*m[14] - m[12]*m[6]*m[11] + m[12]*m[7]*m[10];
        inv[8] = m[4]*m[9]*m[15] - m[4]*m[11]*m[13] - m[8]*m[5]*m[15] + m[8]*m[7]*m[13] + m[12]*m[5]*m[11] - m[12]*m[7]*m[9];
        inv[12] = -m[4]*m[9]*m[14] + m[4]*m[10]*m[13] + m[8]*m[5]*m[14] - m[8]*m[6]*m[13] - m[12]*m[5]*m[10] + m[12]*m[6]*m[9];
        inv[1] = -m[1]*m[10]*m[15] + m[1]*m[11]*m[14] + m[9]*m[2]*m[15] - m[9]*m[3]*m[14] - m[13]*m[2]*m[11] + m[13]*m[3]*m[10];
        inv[5] = m[0]*m[10]*m[15] - m[0]*m[11]*m[14] - m[8]*m[2]*m[15] + m[8]*m[3]*m[14] + m[12]*m[2]*m[11] - m[12]*m[3]*m[10];
        inv[9] = -m[0]*m[9]*m[15] + m[0]*m[11]*m[13] + m[8]*m[1]*m[15] - m[8]*m[3]*m[13] - m[12]*m[1]*m[11] + m[12]*m[3]*m[9];
        inv[13] = m[0]*m[9]*m[14] - m[0]*m[10]*m[13] - m[8]*m[1]*m[14] + m[8]*m[2]*m[13] + m[12]*m[1]*m[10] - m[12]*m[2]*m[9];
        inv[2] = m[1]*m[6]*m[15] - m[1]*m[7]*m[14] - m[5]*m[2]*m[15] + m[5]*m[3]*m[14] + m[13]*m[2]*m[7] - m[13]*m[3]*m[6];
        inv[6] = -m[0]*m[6]*m[15] + m[0]*m[7]*m[14] + m[4]*m[2]*m[15] - m[4]*m[3]*m[14] - m[12]*m[2]*m[7] + m[12]*m[3]*m[6];
        inv[10] = m[0]*m[5]*m[15] - m[0]*m[7]*m[13] - m[4]*m[1]*m[15] + m[4]*m[3]*m[13] + m[12]*m[1]*m[7] - m[12]*m[3]*m[5];
        inv[14] = -m[0]*m[5]*m[14] + m[0]*m[6]*m[13] + m[4]*m[1]*m[14] - m[4]*m[2]*m[13] - m[12]*m[1]*m[6] + m[12]*m[2]*m[5];
        inv[3] = -m[1]*m[6]*m[11] + m[1]*m[7]*m[10] + m[5]*m[2]*m[11] - m[5]*m[3]*m[10] - m[9]*m[2]*m[7] + m[9]*m[3]*m[6];
        inv[7] = m[0]*m[6]*m[11] - m[0]*m[7]*m[10] - m[4]*m[2]*m[11] + m[4]*m[3]*m[10] + m[8]*m[2]*m[7] - m[8]*m[3]*m[6];
        inv[11] = -m[0]*m[5]*m[11] + m[0]*m[7]*m[9] + m[4]*m[1]*m[11] - m[4]*m[3]*m[9] - m[8]*m[1]*m[7] + m[8]*m[3]*m[5];
        inv[15] = m[0]*m[5]*m[10] - m[0]*m[6]*m[9] - m[4]*m[1]*m[10] + m[4]*m[2]*m[9] + m[8]*m[1]*m[6] - m[8]*m[2]*m[5];
        let det = m[0]*inv[0] + m[1]*inv[4] + m[2]*inv[8] + m[3]*inv[12];
        if (!det) return inv;
        det = 1.0 / det;
        for (let i = 0; i < 16; i++) inv[i] *= det;
        return inv;
    }

    // ----------------------------------------------------------------------
    // 3. SHARED GLSL CHUNKS (HEIGHTFIELD, SKY/ATMOS, 3D CLOUDS, AERIAL FOG)
    // ----------------------------------------------------------------------
    const GLSL_COMMON = `#version 300 es
precision highp float;

float hash2(vec2 p) {
    vec3 p3 = fract(vec3(p.xyx) * 0.1031);
    p3 += dot(p3, p3.yzx + 33.33);
    return fract((p3.x + p3.y) * p3.z);
}

float vnoise(vec2 p) {
    vec2 i = floor(p);
    vec2 f = p - i;
    vec2 u = f * f * (3.0 - 2.0 * f);
    float a = hash2(i);
    float b = hash2(i + vec2(1.0, 0.0));
    float c = hash2(i + vec2(0.0, 1.0));
    float d = hash2(i + vec2(1.0, 1.0));
    return a + (b - a) * u.x + (c - a) * u.y + (a - b - c + d) * u.x * u.y;
}

float fbm3(vec2 p) {
    float v = 0.0;
    v += 0.50 * vnoise(p);
    v += 0.25 * vnoise(p * 2.03);
    v += 0.125 * vnoise(p * 4.1209);
    return v / 0.875;
}

float fbm2(vec2 p) {
    return (0.50 * vnoise(p) + 0.25 * vnoise(p * 2.03)) / 0.75;
}

// Identical multi-biome world heightfield to JS sampleTerrainJS()
vec4 sampleTerrain(vec2 wp) {
    vec2 s = wp * 0.00145;
    float elev = fbm3(s + vec2(14.2, 7.6));
    float moist = fbm2(s * 0.78 + vec2(87.5, -31.2));
    float rw = vnoise(s * 0.65 + vec2(-19.3, 41.7)) * 0.25;
    float rRaw = abs(fbm2(s * 0.80 + vec2(rw - 42.1, 19.8)) - 0.5);
    float river = rRaw < 0.042 ? smoothstep(0.0, 1.0, (0.042 - rRaw) / 0.042) : 0.0;
    float h = clamp(elev - river * 0.37, 0.0, 1.0);
    if (h > 0.52) {
        float rw2 = smoothstep(0.0, 1.0, clamp((h - 0.52) / 0.20, 0.0, 1.0));
        float r1 = 1.0 - abs(vnoise(s * 3.8 + vec2(5.1, -8.3)) * 2.0 - 1.0);
        float r2 = 1.0 - abs(vnoise(s * 7.6 + vec2(-3.4, 6.2)) * 2.0 - 1.0);
        h = clamp(h + (r1 * r1 * 0.105 + r2 * r2 * 0.035 - 0.025) * rw2, 0.0, 1.0);
    }
    float y;
    if (h < 0.365) {
        y = -24.0 * ((0.365 - h) / 0.365);
    } else {
        float lh = max((h - 0.365) / 0.635, 1e-5);
        y = lh * 56.0 + pow(lh, 2.35) * 128.0;
    }
    return vec4(y, h, moist, river);
}

// Fast smooth 2D cellular Worley billow for volumetric 3D clouds
float worley2D(vec2 p) {
    vec2 i = floor(p);
    vec2 f = p - i;
    float md = 4.0;
    for (int y = -1; y <= 1; y++) {
        for (int x = -1; x <= 1; x++) {
            vec2 g = vec2(float(x), float(y));
            vec2 o = vec2(hash2(i + g + vec2(17.1, 3.7)), hash2(i + g + vec2(53.3, 29.1)));
            vec2 r = g + 0.15 + 0.70 * o - f;
            md = min(md, dot(r, r));
        }
    }
    return clamp(1.0 - sqrt(md) * 1.15, 0.0, 1.0);
}

// Shared live 3D volumetric cloud density (crisp scattered fair-weather cumulus islands at y = 165..230!)
float sampleCloudDensity3D(vec3 p, float t) {
    float hNorm = clamp((p.y - 165.0) / 65.0, 0.0, 1.0);
    if (hNorm <= 0.0 || hNorm >= 1.0) return 0.0;
    float vProfile = smoothstep(0.0, 0.18, hNorm) * (1.0 - smoothstep(0.32, 1.0, hNorm));
    vec2 wind = vec2(t * 16.0, t * 6.0);
    vec2 shear = vec2(hNorm * 14.0 - t * 3.0, hNorm * 5.0);
    vec2 q = (p.xz - wind + shear) * 0.00205;
    vec2 warp = vec2(fbm2(q * 1.4 + vec2(t * 0.010, 4.1)), fbm2(q * 1.4 + vec2(9.2, -t * 0.008))) - 0.5;
    float macro = fbm3(q + warp * 0.42 + vec2(3.1, 1.7));
    float baseCov = smoothstep(0.56, 0.77, macro);
    if (baseCov <= 0.002) return 0.0;
    float billow = worley2D(q * 3.0 + warp * 0.65) * 0.58 + worley2D(q * 6.4 - warp * 0.45) * 0.42;
    float heightCarve = mix(0.28, 0.68, hNorm);
    float d = smoothstep(heightCarve, heightCarve + 0.24, baseCov * 0.82 + billow * 0.48);
    return d * vProfile;
}

// Fast projected cloud shadow transmittance on ground/sprites at world position wp
float sampleCloudShadow(vec3 wp, vec3 sunDir, float t) {
    float distToBase = (192.0 - wp.y) / max(sunDir.y, 0.35);
    if (distToBase < 0.0) return 1.0;
    vec3 hitP = wp + sunDir * distToBase;
    float d = sampleCloudDensity3D(hitP, t);
    return exp(-d * 0.92);
}

// Physical Rayleigh + Mie sky color (for water reflections & distant horizon)
vec3 evalSky(vec3 rd, vec3 sunDir, float isDay, float t) {
    float up = clamp(rd.y, 0.0, 1.0);
    float sunCos = max(dot(rd, sunDir), 0.0);
    if (isDay > 0.5) {
        vec3 zenith = vec3(0.11, 0.28, 0.62);
        vec3 midSky = vec3(0.32, 0.54, 0.78);
        vec3 horizon = vec3(0.86, 0.80, 0.68);
        vec3 col = mix(horizon, midSky, pow(max(up, 1e-4), 0.42));
        col = mix(col, zenith, pow(max(up, 1e-4), 1.15));
        float mie = pow(sunCos, 6.0) * 0.38 + pow(sunCos, 48.0) * 0.65;
        col += vec3(1.15, 0.82, 0.46) * mie * (1.0 - up * 0.55);
        return col;
    } else {
        vec3 zenith = vec3(0.008, 0.016, 0.042);
        vec3 horizon = vec3(0.032, 0.068, 0.112);
        vec3 col = mix(horizon, zenith, pow(max(up, 1e-4), 0.52));
        float moonHalo = pow(sunCos, 10.0) * 0.08 + pow(sunCos, 90.0) * 0.26;
        col += vec3(0.45, 0.68, 0.95) * moonHalo;
        return col;
    }
}

// Exponential height-aware Rayleigh/Mie aerial perspective fog (calibrated for crisp ALT=950 panoramic clarity!)
vec3 applyAerialFog(vec3 col, vec3 worldPos, vec3 camPos, vec3 sunDir, float isDay, float t) {
    vec3 toP = worldPos - camPos;
    float dist = length(toP);
    vec3 rd = toP / max(dist, 0.001);
    float heightFactor = exp(-max(worldPos.y, 0.0) * 0.0085);
    float fogDensity = isDay > 0.5 ? 0.000070 : 0.000088;
    float fogAmt = 1.0 - exp(-max(dist - 820.0, 0.0) * fogDensity * (0.55 + 0.48 * heightFactor));
    fogAmt = clamp(fogAmt + smoothstep(6400.0, 9600.0, dist), 0.0, 0.85);
    vec3 fogCol = isDay > 0.5 ? vec3(0.46, 0.60, 0.74) : vec3(0.018, 0.036, 0.068);
    float sunCos = max(dot(rd, sunDir), 0.0);
    if (isDay > 0.5) fogCol += vec3(0.28, 0.21, 0.12) * pow(sunCos, 4.0);
    return mix(col, fogCol, fogAmt);
}
`;

    // ----------------------------------------------------------------------
    // 4. SHADER PROGRAMS
    // ----------------------------------------------------------------------
    function compileShader(type, src) {
        const s = gl.createShader(type);
        gl.shaderSource(s, src);
        gl.compileShader(s);
        if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
            throw new Error(gl.getShaderInfoLog(s));
        }
        return s;
    }

    function createProgram(vsSrc, fsSrc) {
        const p = gl.createProgram();
        gl.attachShader(p, compileShader(gl.VERTEX_SHADER, vsSrc));
        gl.attachShader(p, compileShader(gl.FRAGMENT_SHADER, fsSrc));
        gl.linkProgram(p);
        if (!gl.getProgramParameter(p, gl.LINK_STATUS)) {
            throw new Error(gl.getProgramInfoLog(p));
        }
        return p;
    }

    // --- PASS 1: SKY BACKDROP ---
    const skyProg = createProgram(
`#version 300 es
precision highp float;
const vec2 POS[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main() {
    vec2 p = POS[gl_VertexID];
    v_uv = p * 0.5 + 0.5;
    gl_Position = vec4(p, 0.9999, 1.0);
}`,
GLSL_COMMON + `
in vec2 v_uv;
uniform mat4 u_invVP;
uniform vec3 u_camPos;
uniform vec3 u_sunDir;
uniform float u_isDay;
uniform float u_time;
out vec4 fragColor;

void main() {
    vec4 ndcFar = vec4(v_uv * 2.0 - 1.0, 1.0, 1.0);
    vec4 wp = u_invVP * ndcFar;
    vec3 rd = normalize(wp.xyz / wp.w - u_camPos);
    vec3 sky = evalSky(rd, u_sunDir, u_isDay, u_time);
    fragColor = vec4(sky, 1.0);
}`);

    // --- PASS 2: INFINITE 3D GEOMETRY CLIPMAP PBR TERRAIN ---
    const terrainProg = createProgram(
GLSL_COMMON + `
in vec2 a_gridPos;
uniform mat4 u_vp;
uniform vec2 u_snapOrigin;
uniform float u_gridStep;
out vec3 v_worldPos;
out vec4 v_tInfo;

void main() {
    vec2 wp = u_snapOrigin + a_gridPos * u_gridStep;
    vec4 tInfo = sampleTerrain(wp);
    v_worldPos = vec3(wp.x, tInfo.x, wp.y);
    v_tInfo = tInfo;
    gl_Position = u_vp * vec4(v_worldPos, 1.0);
}`,
GLSL_COMMON + `
in vec3 v_worldPos;
in vec4 v_tInfo;
uniform sampler2D u_groundTex;
uniform vec3 u_camPos;
uniform vec3 u_sunDir;
uniform float u_isDay;
uniform float u_time;
out vec4 fragColor;

vec3 sampleGroundMat(int q, vec2 wp) {
    vec2 qOff = vec2(float(q & 1) * 0.5, float((q >> 1) & 1) * 0.5);
    vec2 uv0 = fract(wp * 0.0145) * 0.46 + 0.02 + qOff;
    vec2 rot = vec2(wp.y * 0.0092 + 0.37, -wp.x * 0.0092 + 0.61);
    vec2 uv1 = fract(rot) * 0.46 + 0.02 + qOff;
    float mixW = 0.25 + 0.45 * vnoise(wp * 0.0085);
    vec3 s0 = texture(u_groundTex, uv0).rgb;
    vec3 s1 = texture(u_groundTex, uv1).rgb;
    vec3 c = mix(s0, s1, mixW);
    return pow(max(c, vec3(0.0)), vec3(2.2));
}

void main() {
    vec2 wp = v_worldPos.xz;
    float h = v_tInfo.y;
    float moist = v_tInfo.z;
    float river = v_tInfo.w;

    float eps = 3.5;
    float hL = sampleTerrain(wp - vec2(eps, 0.0)).x;
    float hR = sampleTerrain(wp + vec2(eps, 0.0)).x;
    float hD = sampleTerrain(wp - vec2(0.0, eps)).x;
    float hU = sampleTerrain(wp + vec2(0.0, eps)).x;
    vec3 N = normalize(vec3(hL - hR, 2.0 * eps, hD - hU));
    float slope = 1.0 - N.y;

    float wSand = (1.0 - smoothstep(0.365, 0.42, h)) * (1.0 - river * 0.45);
    float wRock = smoothstep(0.60, 0.72, h);
    wRock = max(wRock, smoothstep(0.11, 0.26, slope));
    float wSnow = clamp(smoothstep(0.73, 0.84, h) - slope * 2.1, 0.0, 0.95);
    float grove = vnoise(wp * 0.0075 + vec2(-12.1, 24.8));
    float wForest = clamp((grove - 0.42) * 1.9 + (moist - 0.45) * 1.1, 0.0, 0.9) * (1.0 - wSand) * (1.0 - wRock) * (1.0 - wSnow);
    float wGrass = max(0.0, 1.0 - wSand - wForest - wRock - wSnow);
    float wSum = wSand + wForest + wRock + wSnow + wGrass + 1e-4;
    wSand /= wSum; wForest /= wSum; wRock /= wSum; wSnow /= wSum; wGrass /= wSum;

    vec3 mGrass = sampleGroundMat(0, wp);
    vec3 mForest = sampleGroundMat(1, wp) * 0.78;
    vec3 mSand = sampleGroundMat(2, wp);
    vec3 mRock = sampleGroundMat(3, wp);
    vec3 mSnow = vec3(0.76, 0.82, 0.89);

    float wet = 1.0 - smoothstep(0.365, 0.392, h);
    mSand *= mix(1.0, 0.62, wet);

    float macroVar = 0.84 + 0.32 * vnoise(wp * 0.0038 + vec2(31.4, -17.2));
    vec3 albedo = (mGrass * wGrass * macroVar + mForest * wForest + mSand * wSand + mRock * wRock + mSnow * wSnow);
    float rough = wGrass * 0.88 + wForest * 0.86 + wSand * mix(0.74, 0.22, wet) + wRock * 0.56 + wSnow * 0.32;

    float sh1 = sampleTerrain(wp + u_sunDir.xz * 26.0).x - (v_worldPos.y + u_sunDir.y * 26.0);
    float sh2 = sampleTerrain(wp + u_sunDir.xz * 72.0).x - (v_worldPos.y + u_sunDir.y * 72.0);
    float hillShadow = 1.0 - clamp(max(sh1, sh2) * 0.045, 0.0, 0.78);
    float cldShadow = sampleCloudShadow(v_worldPos, u_sunDir, u_time);
    float sunVis = hillShadow * cldShadow;

    vec3 V = normalize(u_camPos - v_worldPos);
    vec3 H = normalize(u_sunDir + V);
    float nDotL = max(dot(N, u_sunDir), 0.0);
    float nDotV = max(dot(N, V), 0.001);
    float nDotH = max(dot(N, H), 0.0);
    float vDotH = max(dot(V, H), 0.0);

    float a = rough * rough;
    float a2 = a * a;
    float denom = nDotH * nDotH * (a2 - 1.0) + 1.0;
    float D = a2 / (3.14159 * denom * denom + 1e-4);
    float F = 0.04 + 0.96 * pow(1.0 - vDotH, 5.0);
    float kG = (rough + 1.0) * (rough + 1.0) * 0.125;
    float G = (nDotV / (nDotV * (1.0 - kG) + kG)) * (nDotL / (nDotL * (1.0 - kG) + kG));
    float spec = (D * F * G) / (4.0 * nDotV * nDotL + 0.001);

    float skyWrap = 0.5 + 0.5 * N.y;
    vec3 col;
    if (u_isDay > 0.5) {
        vec3 sunIrr = vec3(2.35, 2.02, 1.56) * nDotL * sunVis;
        vec3 skyIrr = vec3(0.26, 0.42, 0.68) * skyWrap * (0.55 + 0.45 * cldShadow);
        vec3 bounce = vec3(0.11, 0.14, 0.08) * (1.0 - skyWrap);
        col = albedo * (sunIrr + skyIrr + bounce) + vec3(1.15, 1.02, 0.85) * spec * nDotL * sunVis * 0.55;
    } else {
        vec3 moonIrr = vec3(0.12, 0.19, 0.30) * nDotL * sunVis;
        vec3 skyIrr = vec3(0.018, 0.036, 0.072) * skyWrap;
        col = albedo * (moonIrr + skyIrr) + vec3(0.32, 0.48, 0.68) * spec * nDotL * sunVis * 0.38;
    }

    col = applyAerialFog(col, v_worldPos, u_camPos, u_sunDir, u_isDay, u_time);
    fragColor = vec4(col, 1.0);
}`);

    // --- PASS 3: TRUE 3D PERSPECTIVE WATER ---
    const waterProg = createProgram(
GLSL_COMMON + `
in vec2 a_gridPos;
uniform mat4 u_vp;
uniform vec2 u_snapOrigin;
uniform float u_gridStep;
out vec3 v_worldPos;

void main() {
    vec2 wp = u_snapOrigin + a_gridPos * u_gridStep;
    v_worldPos = vec3(wp.x, 0.0, wp.y);
    gl_Position = u_vp * vec4(v_worldPos, 1.0);
}`,
GLSL_COMMON + `
in vec3 v_worldPos;
uniform vec3 u_camPos;
uniform vec3 u_sunDir;
uniform float u_isDay;
uniform float u_time;
out vec4 fragColor;

float waveHeight(vec2 p, float t) {
    float w1 = vnoise(p * 0.095 + vec2(t * 0.55, t * 0.72));
    float w2 = vnoise(p * 0.185 + vec2(-t * 0.48, t * 0.64));
    float w3 = vnoise(p * 0.340 + vec2(t * 0.82, -t * 0.52));
    return w1 * 0.52 + w2 * 0.32 + w3 * 0.16;
}

void main() {
    float bedY = sampleTerrain(v_worldPos.xz).x;
    float depth = -bedY;
    if (depth < -0.25) discard;
    float dClamped = max(depth, 0.0);

    vec2 wp = v_worldPos.xz;
    float eps = 0.85;
    float h0 = waveHeight(wp, u_time);
    float hx = waveHeight(wp + vec2(eps, 0.0), u_time);
    float hz = waveHeight(wp + vec2(0.0, eps), u_time);
    vec3 N = normalize(vec3((h0 - hx) * 0.72, 1.0, (h0 - hz) * 0.72));

    vec3 V = normalize(u_camPos - v_worldPos);
    vec3 R = reflect(-V, N);
    float nDotV = max(dot(N, V), 0.001);
    float fresnel = clamp(0.04 + 0.96 * pow(1.0 - nDotV, 5.0), 0.04, 0.92);

    float absorb = 1.0 - exp(-dClamped * 0.14);
    vec3 shallowCol = u_isDay > 0.5 ? vec3(0.09, 0.28, 0.25) : vec3(0.008, 0.026, 0.036);
    vec3 deepCol    = u_isDay > 0.5 ? vec3(0.012, 0.062, 0.135) : vec3(0.002, 0.008, 0.022);
    vec3 waterCol = mix(shallowCol, deepCol, absorb);

    float caust = pow(worley2D(wp * 0.085 + vec2(u_time * 0.22, -u_time * 0.16)), 2.2);
    float cldShadow = sampleCloudShadow(v_worldPos, u_sunDir, u_time);
    float shallowMask = exp(-dClamped * 0.24);
    waterCol += (u_isDay > 0.5 ? vec3(0.16, 0.24, 0.20) : vec3(0.014, 0.030, 0.036)) * caust * shallowMask * cldShadow;

    vec3 reflSky = evalSky(vec3(R.x, max(R.y, 0.02), R.z), u_sunDir, u_isDay, u_time);
    float reflCloud = sampleCloudDensity3D(v_worldPos + R * (192.0 / max(R.y, 0.22)), u_time);
    vec3 cldTint = u_isDay > 0.5 ? vec3(0.88, 0.86, 0.82) : vec3(0.05, 0.08, 0.14);
    reflSky = mix(reflSky, cldTint, reflCloud * 0.55);

    vec3 col = mix(waterCol * (0.52 + 0.48 * cldShadow), reflSky, fresnel * 0.82);

    vec3 H = normalize(u_sunDir + V);
    float nDotH = max(dot(N, H), 0.0);
    float specBroad = pow(nDotH, 48.0) * 0.35;
    float specSharp = pow(nDotH, 320.0) * 2.4;
    vec3 specCol = u_isDay > 0.5 ? vec3(2.4, 2.0, 1.45) : vec3(0.45, 0.72, 1.05);
    col += specCol * (specBroad + specSharp) * cldShadow;

    float foamWave = sin(dClamped * 2.6 - u_time * 1.4 + h0 * 4.0) * 0.5 + 0.5;
    float foam = (1.0 - smoothstep(0.0, 1.35, dClamped)) * (0.35 + 0.65 * foamWave);
    vec3 foamCol = u_isDay > 0.5 ? vec3(0.72, 0.76, 0.75) : vec3(0.07, 0.11, 0.15);
    col = mix(col, foamCol * (0.55 + 0.45 * cldShadow), foam * 0.55);

    col = applyAerialFog(col, v_worldPos, u_camPos, u_sunDir, u_isDay, u_time);
    float edgeAlpha = smoothstep(-0.15, 0.45, depth);
    fragColor = vec4(col, edgeAlpha);
}`);

    // --- PASS 4: INSTANCED GROUND SHADOW & NIGHT HEARTHLIGHT DECALS ---
    const decalProg = createProgram(
GLSL_COMMON + `
in vec2 a_quad;
in vec4 a_posRad;
in vec4 a_colorAmt;
uniform mat4 u_vp;
out vec2 v_uv;
out vec4 v_col;
out vec3 v_worldPos;

void main() {
    vec2 off = a_quad * a_posRad.w;
    vec2 wp = a_posRad.xz + off;
    float wy = max(sampleTerrain(wp).x, 0.0) + 0.55;
    v_worldPos = vec3(wp.x, wy, wp.y);
    v_uv = a_quad;
    v_col = a_colorAmt;
    gl_Position = u_vp * vec4(v_worldPos, 1.0);
}`,
GLSL_COMMON + `
in vec2 v_uv;
in vec4 v_col;
in vec3 v_worldPos;
uniform vec3 u_camPos;
uniform float u_isDay;
out vec4 fragColor;

void main() {
    float r2 = dot(v_uv, v_uv);
    if (r2 > 1.0) discard;
    float dist = length(v_worldPos - u_camPos);
    float fade = 1.0 - smoothstep(3800.0, 5600.0, dist);
    float falloff = pow(1.0 - r2, 1.85) / (1.0 + r2 * 2.2);
    float a = abs(v_col.a) * falloff * fade;
    fragColor = vec4(v_col.rgb * a, a);
}`);

    // --- PASS 5: INSTANCED 2D DIORAMA SPRITES AS Y-AXIS 3D BILLBOARDS ---
    const spriteProg = createProgram(
GLSL_COMMON + `
in vec2 a_quad;
in vec4 a_posScale;
in vec4 a_uvRect;
in vec4 a_meta;
uniform mat4 u_vp;
uniform vec3 u_camRight;
uniform vec3 u_camUp;
uniform vec3 u_camFwd;
out vec2 v_uv;
out vec2 v_local;
out vec3 v_worldPos;
out vec4 v_meta;

void main() {
    vec3 upAxis = normalize(mix(vec3(0.0, 1.0, 0.0), u_camUp, 0.24));
    vec3 rightAxis = normalize(vec3(u_camRight.x, 0.0, u_camRight.z));
    vec3 worldPos = a_posScale.xyz
        + rightAxis * (a_quad.x * a_posScale.w)
        + upAxis    * (a_quad.y * a_meta.x);
    v_worldPos = worldPos;
    v_local = vec2(a_quad.x + 0.5, a_quad.y);
    float u = mix(a_uvRect.x, a_uvRect.z, a_meta.w > 0.5 ? (1.0 - v_local.x) : v_local.x);
    float v = mix(a_uvRect.w, a_uvRect.y, v_local.y);
    v_uv = vec2(u, v);
    v_meta = a_meta;
    gl_Position = u_vp * vec4(worldPos, 1.0);
}`,
GLSL_COMMON + `
in vec2 v_uv;
in vec2 v_local;
in vec3 v_worldPos;
in vec4 v_meta;
uniform sampler2D u_atlasTex;
uniform vec3 u_camPos;
uniform vec3 u_sunDir;
uniform float u_isDay;
uniform float u_time;
out vec4 fragColor;

void main() {
    vec4 tex = texture(u_atlasTex, v_uv);
    if (tex.a < 0.85) discard;
    vec3 cleanRgb = tex.rgb;
    if (v_meta.y < 0.5) {
        float cMax = max(cleanRgb.r, max(cleanRgb.g, cleanRgb.b));
        float cMin = min(cleanRgb.r, min(cleanRgb.g, cleanRgb.b));
        float sat = cMax - cMin;
        float lumTex = dot(cleanRgb, vec3(0.299, 0.587, 0.114));
        if (sat < 0.16 && lumTex > 0.44) discard;
        if (tex.a < 0.99 && lumTex > 0.42) cleanRgb *= 0.65;
    }

    vec3 albedo = pow(max(cleanRgb, vec3(0.0)), vec3(2.2));
    float lum = dot(albedo, vec3(0.299, 0.587, 0.114));
    float cldShadow = sampleCloudShadow(v_worldPos, u_sunDir, u_time);

    float baseAO = mix(0.62, 1.0, smoothstep(0.0, 0.18, v_local.y));
    if (v_meta.y > 3.5) baseAO = 1.0;

    float varTone = 0.90 + 0.20 * v_meta.z;
    albedo *= varTone;

    vec3 col;
    if (u_isDay > 0.5) {
        float sunMask = clamp(lum * 2.2, 0.0, 1.0);
        vec3 sunBoost = mix(vec3(0.55, 0.68, 0.92), vec3(1.55, 1.38, 1.12), sunMask);
        col = albedo * sunBoost * (0.48 + 0.52 * cldShadow) * baseAO;
    } else {
        vec3 moonCol = albedo * vec3(0.11, 0.17, 0.28) * (0.62 + 0.38 * cldShadow) * baseAO;
        col = moonCol;
        float warmth = max(0.0, tex.r - tex.b * 1.12) * smoothstep(0.32, 0.72, tex.r);
        if (v_meta.y > 0.5 && v_meta.y < 3.5 && warmth > 0.08) {
            float flicker = 0.85 + 0.15 * sin(u_time * 7.5 + v_meta.z * 40.0);
            col += vec3(3.2, 1.65, 0.55) * warmth * flicker * (v_meta.y > 1.5 && v_meta.y < 2.5 ? 2.4 : 1.5);
        }
        float cyanGlow = max(0.0, tex.g + tex.b - tex.r * 1.6) * smoothstep(0.45, 0.85, tex.g);
        if ((v_meta.y > 0.5 && v_meta.y < 1.5 || v_meta.y > 3.5) && cyanGlow > 0.15) {
            col += vec3(0.45, 2.2, 1.55) * cyanGlow;
        }
    }

    col = applyAerialFog(col, v_worldPos, u_camPos, u_sunDir, u_isDay, u_time);
    fragColor = vec4(col, 1.0);
}`);

    // --- PASS 6: TRUE 3D CATENARY MESH CABLES & WHITE OPTICAL LASERS ---
    const lineProg = createProgram(
`#version 300 es
precision highp float;
in vec3 a_pos;
in vec4 a_col;
uniform mat4 u_vp;
out vec4 v_col;
void main() {
    v_col = a_col;
    gl_Position = u_vp * vec4(a_pos, 1.0);
}`,
`#version 300 es
precision highp float;
in vec4 v_col;
out vec4 fragColor;
void main() {
    fragColor = v_col;
}`);

    // --- PASS 6B: DOWNWARD-LOOKING TRANSLUCENT 3D VOLUMETRIC CLOUD DECK ---
    const cloudDeckProg = createProgram(
`#version 300 es
precision highp float;
const vec2 POS[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main() {
    vec2 p = POS[gl_VertexID];
    v_uv = p * 0.5 + 0.5;
    gl_Position = vec4(p, 0.0, 1.0);
}`,
GLSL_COMMON + `
in vec2 v_uv;
uniform mat4 u_invVP;
uniform vec3 u_camPos;
uniform vec3 u_sunDir;
uniform float u_isDay;
uniform float u_time;
out vec4 fragColor;

void main() {
    vec4 ndcFar = vec4(v_uv * 2.0 - 1.0, 1.0, 1.0);
    vec4 wp = u_invVP * ndcFar;
    vec3 rd = normalize(wp.xyz / wp.w - u_camPos);
    if (rd.y >= -0.02 || u_camPos.y < 185.0) discard;

    float tTop = max((230.0 - u_camPos.y) / rd.y, 0.0);
    float tBot = min((165.0 - u_camPos.y) / rd.y, 5400.0);
    if (tBot <= tTop) discard;

    const int STEPS = 10;
    float dt = (tBot - tTop) / float(STEPS);
    float jitter = hash2(gl_FragCoord.xy + fract(u_time) * 19.0);
    float tRay = tTop + dt * jitter;
    float trans = 1.0;
    vec3 acc = vec3(0.0);

    for (int i = 0; i < STEPS; i++) {
        vec3 p = u_camPos + rd * tRay;
        float d = sampleCloudDensity3D(p, u_time);
        if (d > 0.005) {
            float tau = 0.0;
            tau += sampleCloudDensity3D(p + u_sunDir * 12.0, u_time) * 1.55;
            tau += sampleCloudDensity3D(p + u_sunDir * 28.0, u_time) * 1.65;
            tau += sampleCloudDensity3D(p + u_sunDir * 56.0, u_time) * 1.15;
            float hNorm = clamp((p.y - 165.0) / 65.0, 0.0, 1.0);
            float oct0 = exp(-tau * 2.25);
            float oct1 = 0.50 * exp(-tau * 0.52);
            float oct2 = 0.20 * exp(-tau * 0.16);
            float sunE = (oct0 * 0.64 + oct1 * 0.25 + oct2 * 0.11) * (1.0 - 0.42 * exp(-d * 3.6));
            float silver = (1.0 - d) * d * 2.8 * oct0;
            vec3 rad;
            if (u_isDay > 0.5) {
                vec3 sunCol = vec3(2.35, 2.12, 1.78) * sunE + vec3(0.72, 0.66, 0.58) * silver;
                vec3 ambCol = mix(vec3(0.11, 0.19, 0.38), vec3(0.32, 0.46, 0.68), hNorm);
                rad = sunCol + ambCol;
            } else {
                vec3 moonCol = vec3(0.10, 0.16, 0.27) * sunE + vec3(0.04, 0.06, 0.09) * silver;
                vec3 ambCol = mix(vec3(0.005, 0.012, 0.030), vec3(0.016, 0.034, 0.066), hNorm);
                rad = moonCol + ambCol;
            }
            float ext = exp(-d * dt * 0.019);
            acc += trans * (1.0 - ext) * rad;
            trans *= ext;
            if (trans < 0.08) break;
        }
        tRay += dt;
    }

    float cov = 1.0 - trans;
    if (cov <= 0.005) discard;
    float farFade = 1.0 - smoothstep(3200.0, 5400.0, tTop);
    float outA = cov * farFade * (u_isDay > 0.5 ? 0.34 : 0.22);
    fragColor = vec4(acc / cov, outA);
}`);

    // --- PASS 7: CINEMA GPU POST-PROCESSING (TILT-SHIFT DoF, BLOOM, ACES, CURVED CRT!) ---
    const postProg = createProgram(
`#version 300 es
precision highp float;
const vec2 POS[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
out vec2 v_uv;
void main() {
    vec2 p = POS[gl_VertexID];
    v_uv = p * 0.5 + 0.5;
    gl_Position = vec4(p, 0.0, 1.0);
}`,
`#version 300 es
precision highp float;
in vec2 v_uv;
uniform sampler2D u_sceneTex;
uniform vec2 u_resolution;
uniform float u_time;
uniform float u_isDay;
uniform float u_crtEnabled;
uniform float u_dofEnabled;
uniform float u_glitchScale;
out vec4 fragColor;

vec3 acesToneMap(vec3 x) {
    const float a = 2.51, b = 0.03, c = 2.43, d = 0.59, e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

float hash12(vec2 p) {
    vec3 p3 = fract(vec3(p.xyx) * 0.1031);
    p3 += dot(p3, p3.yzx + 33.33);
    return fract((p3.x + p3.y) * p3.z);
}

vec2 crtBarrel(vec2 uv) {
    vec2 c = uv * 2.0 - 1.0;
    float r2 = dot(c, c);
    c *= 0.985 + 0.020 * r2;
    return c * 0.5 + 0.5;
}

void main() {
    vec2 uv = u_crtEnabled > 0.5 ? crtBarrel(v_uv) : v_uv;
    if (uv.x < 0.0 || uv.x > 1.0 || uv.y < 0.0 || uv.y > 1.0) {
        fragColor = vec4(0.01, 0.015, 0.012, 1.0);
        return;
    }

    vec2 px = 1.0 / u_resolution;

    float blurRad = 0.0;
    if (u_dofEnabled > 0.5) {
        float focusDist = abs(uv.y - 0.50);
        blurRad = smoothstep(0.18, 0.54, focusDist) * 1.9;
    }
    if (u_crtEnabled > 0.5) blurRad += 0.52;

    vec2 fromCenter = uv - 0.5;
    float edgeR = dot(fromCenter, fromCenter);
    vec2 caShift = (u_crtEnabled > 0.5) ? fromCenter * edgeR * (0.0052 * u_glitchScale) : vec2(0.0);

    vec3 col = vec3(0.0);
    if (blurRad > 0.15) {
        const vec2 K[8] = vec2[8](
            vec2( 1.0,  0.0), vec2(-1.0,  0.0), vec2( 0.0,  1.0), vec2( 0.0, -1.0),
            vec2( 0.7,  0.7), vec2(-0.7,  0.7), vec2( 0.7, -0.7), vec2(-0.7, -0.7)
        );
        vec3 c0 = vec3(
            texture(u_sceneTex, uv + caShift).r,
            texture(u_sceneTex, uv).g,
            texture(u_sceneTex, uv - caShift).b
        );
        col = c0 * 0.28;
        for (int i = 0; i < 8; i++) {
            vec2 o = K[i] * px * blurRad;
            col += texture(u_sceneTex, uv + o).rgb * 0.09;
        }
    } else {
        col = vec3(
            texture(u_sceneTex, uv + caShift).r,
            texture(u_sceneTex, uv).g,
            texture(u_sceneTex, uv - caShift).b
        );
    }

    vec3 bloom = vec3(0.0);
    const vec2 BK[8] = vec2[8](
        vec2( 2.5,  0.0), vec2(-2.5,  0.0), vec2( 0.0,  2.5), vec2( 0.0, -2.5),
        vec2( 4.5,  4.5), vec2(-4.5,  4.5), vec2( 4.5, -4.5), vec2(-4.5, -4.5)
    );
    for (int i = 0; i < 8; i++) {
        vec3 s = texture(u_sceneTex, uv + BK[i] * px * 2.0).rgb;
        bloom += max(s - vec3(0.85), vec3(0.0));
    }
    col += bloom * (u_isDay > 0.5 ? 0.045 : 0.095);

    col = pow(acesToneMap(col), vec3(1.0 / 2.2));

    if (u_crtEnabled > 0.5) {
        vec2 frag = uv * u_resolution;
        float scan = sin(frag.y * 2.094395) * 0.5 + 0.5;
        float scanDepth = (u_isDay > 0.5 ? 0.14 : 0.22) * (0.65 + 0.35 * u_glitchScale);
        col *= 1.0 - scanDepth * (1.0 - scan);

        int sub = int(mod(frag.x, 3.0));
        vec3 mask = sub == 0 ? vec3(1.055, 0.965, 0.965) : (sub == 1 ? vec3(0.965, 1.055, 0.965) : vec3(0.965, 0.965, 1.055));
        col *= mask;

        float barY = fract(u_time * 0.13);
        float dBar = abs(uv.y - (1.0 - barY));
        float hum = exp(-dBar * dBar * 240.0) * (u_isDay > 0.5 ? 0.060 : 0.052) * u_glitchScale;
        col += vec3(0.75, 0.95, 0.85) * hum;

        float stepT = floor(u_time * 15.0);
        float grain = (hash12(floor(frag * 0.65) + stepT * 19.3) - 0.5) * (u_isDay > 0.5 ? 0.045 : 0.055);
        col += vec3(grain);

        float glare = (1.0 - smoothstep(0.0, 0.68, length((uv - vec2(0.14, 0.88)) * vec2(1.1, 1.6)))) * (u_isDay > 0.5 ? 0.085 : 0.060);
        col += vec3(0.82, 0.95, 0.90) * glare;

        vec2 vc = (uv - 0.5) * 2.0;
        float vig = 1.0 - dot(vc, vc) * (u_isDay > 0.5 ? 0.24 : 0.34);
        float edgeBezel = 1.0 - smoothstep(0.965, 1.0, max(abs(vc.x), abs(vc.y)));
        col *= clamp(vig, 0.35, 1.0) * (0.55 + 0.45 * edgeBezel);
    } else {
        vec2 vc = (uv - 0.5) * 2.0;
        col *= clamp(1.0 - dot(vc, vc) * 0.14, 0.65, 1.0);
    }

    fragColor = vec4(clamp(col, 0.0, 1.0), 1.0);
}`);

    // ----------------------------------------------------------------------
    // 5. GEOMETRY BUFFERS: 3-TIER CLIPMAP + INSTANCED BILLBOARDS & DECALS
    // ----------------------------------------------------------------------
    function buildGridRing(N, holeHalf) {
        const half = N >> 1;
        const verts = new Float32Array((N + 1) * (N + 1) * 2);
        let vi = 0;
        for (let z = 0; z <= N; z++) {
            for (let x = 0; x <= N; x++) {
                verts[vi++] = x - half;
                verts[vi++] = z - half;
            }
        }
        const idx = [];
        const stride = N + 1;
        for (let z = 0; z < N; z++) {
            const cz = z - half + 0.5;
            for (let x = 0; x < N; x++) {
                const cx = x - half + 0.5;
                if (holeHalf > 0 && Math.abs(cx) < holeHalf && Math.abs(cz) < holeHalf) continue;
                const i0 = z * stride + x;
                const i1 = i0 + 1;
                const i2 = i0 + stride;
                const i3 = i2 + 1;
                idx.push(i0, i1, i2, i1, i3, i2);
            }
        }
        const vao = gl.createVertexArray();
        gl.bindVertexArray(vao);
        const vbo = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
        gl.bufferData(gl.ARRAY_BUFFER, verts, gl.STATIC_DRAW);
        gl.enableVertexAttribArray(0);
        gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
        const ebo = gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ebo);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(idx), gl.STATIC_DRAW);
        gl.bindVertexArray(null);
        return { vao, count: idx.length };
    }

    // 3 concentric LOD rings stretching seamlessly out to ~7488 world units (zero horizon seam at ALT=950!)
    const clipTiers = [
        { mesh: buildGridRing(160, 0),  step: 12.0 },  // Inner: ±960 world units
        { mesh: buildGridRing(152, 22), step: 36.0 },  // Mid:   hole ±792, outer ±2736
        { mesh: buildGridRing(156, 22), step: 96.0 },  // Far:   hole ±2112, outer ±7488
    ];

    const waterTiers = [
        { mesh: buildGridRing(80, 0),  step: 20.0 },   // ±800
        { mesh: buildGridRing(76, 10), step: 64.0 },   // hole ±640, outer ±2432
        { mesh: buildGridRing(76, 12), step: 188.0 },  // hole ±2256, outer ±7144
    ];

    const MAX_DECALS = 22000;
    const decalData = new Float32Array(MAX_DECALS * 8);
    const decalVao = gl.createVertexArray();
    gl.bindVertexArray(decalVao);
    const decalQuadBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, decalQuadBuf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, 1,-1, 1,1, -1,1]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    const decalInstBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, decalInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, decalData.byteLength, gl.DYNAMIC_DRAW);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 32, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.FLOAT, false, 32, 16);
    gl.vertexAttribDivisor(2, 1);
    gl.bindVertexArray(null);

    const MAX_SPRITES = 36000;
    const spriteData = new Float32Array(MAX_SPRITES * 12);
    const spriteVao = gl.createVertexArray();
    gl.bindVertexArray(spriteVao);
    const spriteQuadBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, spriteQuadBuf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.5,0, 0.5,0, -0.5,1, 0.5,0, 0.5,1, -0.5,1]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    const spriteInstBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, spriteInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, spriteData.byteLength, gl.DYNAMIC_DRAW);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 48, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 4, gl.FLOAT, false, 48, 16);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 4, gl.FLOAT, false, 48, 32);
    gl.vertexAttribDivisor(3, 1);
    gl.bindVertexArray(null);

    const MAX_LINE_VERTS = 24000;
    const lineVerts = new Float32Array(MAX_LINE_VERTS * 7);
    const lineVao = gl.createVertexArray();
    gl.bindVertexArray(lineVao);
    const lineBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
    gl.bufferData(gl.ARRAY_BUFFER, lineVerts.byteLength, gl.DYNAMIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 28, 0);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 4, gl.FLOAT, false, 28, 12);
    gl.bindVertexArray(null);

    const emptyVao = gl.createVertexArray();

    // ----------------------------------------------------------------------
    // 6. HDR OFFSCREEN FBO + TEXTURES
    // ----------------------------------------------------------------------
    let fbo = null, fboTex = null, fboDepth = null, fboW = 0, fboH = 0;
    const hasFloatFbo = !!gl.getExtension('EXT_color_buffer_float');

    function rebuildFBO(w, h) {
        if (fboW === w && fboH === h && fbo) return;
        fboW = w; fboH = h;
        if (fbo) gl.deleteFramebuffer(fbo);
        if (fboTex) gl.deleteTexture(fboTex);
        if (fboDepth) gl.deleteRenderbuffer(fboDepth);
        fbo = gl.createFramebuffer();
        gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
        fboTex = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, fboTex);
        if (hasFloatFbo) {
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, w, h, 0, gl.RGBA, gl.HALF_FLOAT, null);
        } else {
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, w, h, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
        }
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, fboTex, 0);

        fboDepth = gl.createRenderbuffer();
        gl.bindRenderbuffer(gl.RENDERBUFFER, fboDepth);
        gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT24, w, h);
        gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, fboDepth);
        gl.bindFramebuffer(gl.FRAMEBUFFER, null);
    }

    function createPlaceholderTex(r, g, b, a) {
        const tex = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 1, 1, 0, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array([r, g, b, a]));
        return tex;
    }

    const groundTex = createPlaceholderTex(92, 118, 72, 255);
    const atlasTex = createPlaceholderTex(0, 0, 0, 0);
    let assetsLoaded = 0;

    function loadTex(src, tex, clampEdge) {
        const img = new Image();
        img.decoding = 'async';
        img.onload = () => {
            gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, img);
            gl.generateMipmap(gl.TEXTURE_2D);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
            const wrap = clampEdge ? gl.CLAMP_TO_EDGE : gl.REPEAT;
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, wrap);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, wrap);
            assetsLoaded++;
            if (assetsLoaded >= 2 && reducedMotion) frame(performance.now());
        };
        img.src = src;
    }

    loadTex(window.__HEARTH_GROUND_URI__ || '/assets/sprites/hearth_ground.webp', groundTex, false);
    loadTex(window.__HEARTH_ATLAS_URI__  || '/assets/sprites/hearth_atlas.webp',  atlasTex,  true);

    // ----------------------------------------------------------------------
    // 7. FRUSTUM-CULLED WORLD CHUNK STREAMING (FAST EVEN AT ALT=735!)
    // ----------------------------------------------------------------------
    const ATLAS_W = 720, ATLAS_H = 464;
    const RAW_RECTS = {
        bld_townhouse:   [4,   4,   142, 144],
        bld_spire:       [150, 4,   64,  144],
        bld_greenhouse:  [218, 4,   144, 133],
        bld_workshop:    [366, 4,   144, 129],
        bld_cabin:       [514, 4,   144, 126],
        bld_longhouse:   [4,   152, 144, 116],
        tree_spruce:     [152, 152, 73,  112],
        tree_birch:      [229, 152, 78,  112],
        tree_autumn:     [311, 152, 109, 112],
        boat_sail:       [424, 152, 105, 112],
        tree_pine:       [533, 152, 112, 110],
        tree_willow:     [4,   272, 112, 106],
        tree_oak:        [120, 272, 112, 100],
        camp_flag:       [236, 272, 65,  96],
        camp_tent_bell:  [305, 272, 96,  79],
        drone_quad:      [405, 272, 112, 79],
        drone_solar:     [521, 272, 112, 79],
        camp_tent_ridge: [4,   382, 96,  78],
        camp_firepit:    [104, 382, 96,  73],
        boat_tug:        [204, 382, 112, 73],
    };
    const UV = {};
    for (const k in RAW_RECTS) {
        const r = RAW_RECTS[k];
        UV[k] = [
            (r[0] + 0.5) / ATLAS_W,
            (r[1] + 0.5) / ATLAS_H,
            (r[0] + r[2] - 0.5) / ATLAS_W,
            (r[1] + r[3] - 0.5) / ATLAS_H,
            r[2] / r[3],
        ];
    }

    const CHUNK_SIZE = 260;
    const chunkCache = new Map();

    function buildChunk(cx, cz) {
        const x0 = cx * CHUNK_SIZE, z0 = cz * CHUNK_SIZE;
        const sprites = [];
        const settlements = [];
        const boats = [];

        const sRoll = hash2(cx * 31 + 17, cz * 47 + 23);
        if (sRoll < 0.68) {
            const sx = x0 + (0.20 + hash2(cx * 13 + 7, cz * 19 + 5) * 0.60) * CHUNK_SIZE;
            const sz = z0 + (0.20 + hash2(cx * 23 + 3, cz * 11 + 17) * 0.60) * CHUNK_SIZE;
            const st = sampleTerrainJS(sx, sz);
            if (st.h01 > 0.395 && st.h01 < 0.64) {
                const typeRoll = hash2(cx * 53 + 9, cz * 29 + 11);
                const type = typeRoll < 0.16 ? 'city' : typeRoll < 0.48 ? 'village' : typeRoll < 0.80 ? 'camp' : 'cabin';
                const hub = { id: cx + ':' + cz, type, x: sx, y: st.y, z: sz, seed: sRoll * 100 };
                settlements.push(hub);

                const pushBld = (key, ox, oz, hSize, kind, flip) => {
                    const bx = sx + ox, bz = sz + oz;
                    const bt = sampleTerrainJS(bx, bz);
                    if (bt.h01 < 0.38) return;
                    const uv = UV[key];
                    sprites.push({
                        x: bx, y: bt.y - 0.6, z: bz,
                        w: hSize * uv[4], h: hSize,
                        uv, kind, seed: hash2(bx * 0.3, bz * 0.3), flip: flip ? 1 : 0,
                        shadowR: hSize * 0.55,
                    });
                };

                if (type === 'city') {
                    pushBld('bld_spire', 0, 0, 34, 1, false);
                    const ring1 = 7;
                    const kinds1 = ['bld_townhouse', 'bld_greenhouse', 'bld_workshop', 'bld_longhouse'];
                    for (let i = 0; i < ring1; i++) {
                        const a = (i / ring1) * Math.PI * 2 + sRoll * 6;
                        const rad = 28 + hash2(cx + i * 7, cz + i * 3) * 14;
                        pushBld(kinds1[i % kinds1.length], Math.cos(a) * rad, Math.sin(a) * rad, 19 + (i % 3) * 2.5, 1, i & 1);
                    }
                    const ring2 = 10;
                    const kinds2 = ['bld_cabin', 'bld_townhouse', 'bld_workshop', 'bld_greenhouse', 'bld_longhouse'];
                    for (let i = 0; i < ring2; i++) {
                        const a = (i / ring2) * Math.PI * 2 + 0.4;
                        const rad = 54 + hash2(cx * 3 + i * 11, cz + i * 5) * 22;
                        pushBld(kinds2[i % kinds2.length], Math.cos(a) * rad, Math.sin(a) * rad, 17 + (i % 3) * 2, 1, i & 1);
                    }
                    pushBld('camp_flag', 16, -12, 15, 2, false);
                    pushBld('camp_firepit', -11, 10, 11, 2, false);
                } else if (type === 'village') {
                    pushBld('camp_firepit', 0, 0, 10.5, 2, false);
                    pushBld('camp_flag', 11, -8, 13.5, 2, false);
                    const cnt = 5 + Math.floor(hash2(cx + 3, cz + 19) * 4);
                    const kinds = ['bld_cabin', 'bld_longhouse', 'bld_workshop', 'bld_greenhouse', 'bld_townhouse'];
                    for (let i = 0; i < cnt; i++) {
                        const a = (i / cnt) * Math.PI * 2 + sRoll * 4;
                        const rad = 21 + hash2(cx + i * 13, cz + i * 7) * 16;
                        pushBld(kinds[i % kinds.length], Math.cos(a) * rad, Math.sin(a) * rad, 16 + (i % 2) * 3, 1, i & 1);
                    }
                } else if (type === 'camp') {
                    pushBld('camp_firepit', 0, 0, 10, 2, false);
                    pushBld('camp_flag', 8, -5, 12.5, 2, false);
                    const tc = 3 + Math.floor(hash2(cx + 9, cz + 11) * 2);
                    for (let i = 0; i < tc; i++) {
                        const a = (i / tc) * Math.PI * 2 + 0.5;
                        pushBld(i % 2 === 0 ? 'camp_tent_bell' : 'camp_tent_ridge', Math.cos(a) * 16, Math.sin(a) * 16, 11, 2, i & 1);
                    }
                } else {
                    pushBld('bld_cabin', 0, 0, 17, 1, false);
                    pushBld('camp_firepit', 12, 7, 9, 2, false);
                }
            }
        }

        // Dense wilderness forest stands
        const treeAttempts = 88;
        for (let i = 0; i < treeAttempts; i++) {
            const tx = x0 + hash2(cx * 37 + i * 11, cz * 19 + 3) * CHUNK_SIZE;
            const tz = z0 + hash2(cx * 17 + i * 7, cz * 29 + 13) * CHUNK_SIZE;
            const tr = sampleTerrainJS(tx, tz);
            if (tr.h01 < 0.398 || tr.h01 > 0.675) continue;
            const grove = vnoise(tx * 0.0075 - 12.1, tz * 0.0075 + 24.8);
            const prob = clamp((tr.moist > 0.44 ? 0.64 : 0.24) + (grove - 0.42) * 1.2, 0.06, 0.94);
            if (hash2(cx * 5 + i * 23, cz * 7 + i * 5) > prob) continue;

            let inClearing = false;
            for (let s = 0; s < settlements.length; s++) {
                const st = settlements[s];
                const cr = st.type === 'city' ? 88 : st.type === 'village' ? 48 : 26;
                if (Math.hypot(tx - st.x, tz - st.z) < cr) { inClearing = true; break; }
            }
            if (inClearing) continue;

            const spRoll = hash2(cx * 11 + i * 13, cz * 13 + i * 7);
            let key;
            if (tr.h01 < 0.44 && tr.moist > 0.50 && spRoll < 0.35) key = 'tree_willow';
            else if (tr.h01 > 0.56) key = spRoll < 0.68 ? 'tree_spruce' : spRoll < 0.90 ? 'tree_pine' : 'tree_autumn';
            else if (spRoll < 0.32) key = 'tree_spruce';
            else if (spRoll < 0.56) key = 'tree_pine';
            else if (spRoll < 0.76) key = 'tree_oak';
            else if (spRoll < 0.89) key = 'tree_birch';
            else key = 'tree_autumn';

            const uv = UV[key];
            const hSize = 14.5 + hash2(i * 19 + cx, cz * 3 + i) * 13.0;
            sprites.push({
                x: tx, y: tr.y - 0.5, z: tz,
                w: hSize * uv[4], h: hSize,
                uv, kind: 0, seed: hash2(tx * 0.2, tz * 0.2), flip: (i & 1),
                shadowR: hSize * 0.42,
            });
        }

        // Boats on water
        for (let b = 0; b < 3; b++) {
            const bx = x0 + hash2(cx * 41 + b * 17, cz * 59 + 5) * CHUNK_SIZE;
            const bz = z0 + hash2(cx * 23 + b * 13, cz * 71 + 9) * CHUNK_SIZE;
            const bt = sampleTerrainJS(bx, bz);
            if (bt.h01 < 0.335 && hash2(cx + b * 31, cz + 7) < 0.52) {
                const isSail = hash2(cx * 7 + b, cz * 11) < 0.55;
                boats.push({
                    x: bx, z: bz,
                    vx: (hash2(cx + b, cz + 3) - 0.5) * 4.5,
                    vz: (hash2(cx + 5, cz + b) - 0.5) * 4.5,
                    uv: UV[isSail ? 'boat_sail' : 'boat_tug'],
                    h: isSail ? 16.0 : 11.5,
                    seed: hash2(bx, bz),
                });
            }
        }

        const chunk = { cx, cz, sprites, settlements, boats };
        chunkCache.set(cx + ',' + cz, chunk);
        if (chunkCache.size > 1500) {
            const firstKey = chunkCache.keys().next().value;
            chunkCache.delete(firstKey);
        }
        return chunk;
    }

    const drones = [];
    for (let i = 0; i < 16; i++) {
        drones.push({
            ox: (hash2(i * 17, 3) - 0.5) * 1600,
            oz: -260 - hash2(i * 29, 7) * 1700,
            alt: 65 + hash2(i * 11, 19) * 75,
            vx: (hash2(i * 5, 13) - 0.5) * 28,
            vz: -12 - hash2(i * 7, 23) * 20,
            uv: UV[i % 2 === 0 ? 'drone_quad' : 'drone_solar'],
            h: 10.0,
            seed: i * 0.13,
        });
    }

    const lasers = [];
    let laserTimer = 0.25;

    // ----------------------------------------------------------------------
    // 8. UNIFORM LOCATIONS & REACTIVE THEME/GLITCH SYNC
    // ----------------------------------------------------------------------
    function getUniforms(prog, names) {
        const u = {};
        for (let i = 0; i < names.length; i++) u[names[i]] = gl.getUniformLocation(prog, names[i]);
        return u;
    }
    const uSky     = getUniforms(skyProg,       ['u_invVP', 'u_camPos', 'u_sunDir', 'u_isDay', 'u_time']);
    const uTerrain = getUniforms(terrainProg,   ['u_vp', 'u_snapOrigin', 'u_gridStep', 'u_groundTex', 'u_camPos', 'u_sunDir', 'u_isDay', 'u_time']);
    const uWater   = getUniforms(waterProg,     ['u_vp', 'u_snapOrigin', 'u_gridStep', 'u_camPos', 'u_sunDir', 'u_isDay', 'u_time']);
    const uDecal   = getUniforms(decalProg,     ['u_vp', 'u_camPos', 'u_isDay']);
    const uSprite  = getUniforms(spriteProg,    ['u_vp', 'u_camRight', 'u_camUp', 'u_camFwd', 'u_atlasTex', 'u_camPos', 'u_sunDir', 'u_isDay', 'u_time']);
    const uLine    = getUniforms(lineProg,      ['u_vp']);
    const uCloudDk = getUniforms(cloudDeckProg, ['u_invVP', 'u_camPos', 'u_sunDir', 'u_isDay', 'u_time']);
    const uPost    = getUniforms(postProg,      ['u_sceneTex', 'u_resolution', 'u_time', 'u_isDay', 'u_crtEnabled', 'u_dofEnabled', 'u_glitchScale']);

    const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    window.addEventListener('hearth-theme-change', () => {
        state.isDay = readThemeIsDay();
        if (reducedMotion) frame(performance.now());
    });
    if (typeof MutationObserver !== 'undefined' && document.body) {
        new MutationObserver(() => {
            state.isDay = readThemeIsDay();
            if (reducedMotion) frame(performance.now());
        }).observe(document.body, { attributes: true, attributeFilter: ['data-theme', 'data-glitch'] });
    }

    // ----------------------------------------------------------------------
    // 9. MAIN RENDER LOOP
    // ----------------------------------------------------------------------
    let camX = 120, camZ = 420;
    let width = 1280, height = 800;
    let lastTs = performance.now();

    function resize() {
        const dpr = Math.min(window.devicePixelRatio || 1, 1.35);
        width = Math.max(320, Math.floor(window.innerWidth * dpr));
        height = Math.max(240, Math.floor(window.innerHeight * dpr));
        canvas.width = width;
        canvas.height = height;
        rebuildFBO(width, height);
        if (reducedMotion) frame(performance.now());
    }
    window.addEventListener('resize', resize);
    resize();

    function pushRibbon3D(buf, count, ax, ay, az, bx, by, bz, camRight, halfW, r, g, b, alpha) {
        if (count + 6 > MAX_LINE_VERTS) return count;
        const rx = camRight[0] * halfW, ry = camRight[1] * halfW, rz = camRight[2] * halfW;
        const pts = [
            ax - rx, ay - ry, az - rz,
            ax + rx, ay + ry, az + rz,
            bx - rx, by - ry, bz - rz,
            ax + rx, ay + ry, az + rz,
            bx + rx, by + ry, bz + rz,
            bx - rx, by - ry, bz - rz,
        ];
        let o = count * 7;
        for (let i = 0; i < 6; i++) {
            buf[o++] = pts[i * 3];
            buf[o++] = pts[i * 3 + 1];
            buf[o++] = pts[i * 3 + 2];
            buf[o++] = r; buf[o++] = g; buf[o++] = b; buf[o++] = alpha;
        }
        return count + 6;
    }

    function frame(now) {
        const dt = Math.min((now - lastTs) / 1000, 0.05);
        lastTs = now;
        const t = now * 0.001;
        const isDay = state.isDay ? 1.0 : 0.0;
        const glitchScale = readGlitchScale();

        if (!reducedMotion && !state.paused) {
            camX += 11.5 * dt;
            camZ -= 24.0 * dt;
        }

        const groundUnderCam = terrainYJS(camX, camZ);
        const camY = Math.max(groundUnderCam + state.altitude * 0.72, state.altitude) + Math.sin(t * 0.25) * 3.5;
        const pitchRad = (state.tiltDeg + Math.sin(t * 0.31) * 0.30) * (Math.PI / 180);
        const yawRad = 0.22 + Math.sin(t * 0.19) * 0.018;
        const lookDist = 520.0;
        const tx = camX + Math.sin(yawRad) * Math.cos(pitchRad) * lookDist;
        const ty = camY - Math.sin(pitchRad) * lookDist;
        const tz = camZ - Math.cos(yawRad) * Math.cos(pitchRad) * lookDist;
        const roll = Math.sin(t * 0.27) * 0.007;

        const proj = mat4Perspective(42 * Math.PI / 180, width / height, 22.0, 10500.0);
        const cam = mat4LookAt(camX, camY, camZ, tx, ty, tz, Math.sin(roll), Math.cos(roll), 0);
        const vp = mat4Mul(proj, cam.mat);
        const invVP = mat4Invert(vp);

        const sunLen = Math.hypot(-0.44, 0.50, -0.74);
        const sunDir = [-0.44 / sunLen, 0.50 / sunLen, -0.74 / sunLen];

        // --- BIND HDR OFFSCREEN FBO ---
        gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
        gl.viewport(0, 0, width, height);
        gl.depthMask(true);
        gl.clearColor(0, 0, 0, 1);
        gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

        // 1. SKY BACKDROP
        gl.disable(gl.DEPTH_TEST);
        gl.disable(gl.BLEND);
        gl.useProgram(skyProg);
        gl.bindVertexArray(emptyVao);
        gl.uniformMatrix4fv(uSky.u_invVP, false, invVP);
        gl.uniform3f(uSky.u_camPos, camX, camY, camZ);
        gl.uniform3f(uSky.u_sunDir, sunDir[0], sunDir[1], sunDir[2]);
        gl.uniform1f(uSky.u_isDay, isDay);
        gl.uniform1f(uSky.u_time, t);
        gl.drawArrays(gl.TRIANGLES, 0, 3);

        // 2. INFINITE 3D PERSPECTIVE GEOMETRY CLIPMAP TERRAIN
        gl.enable(gl.DEPTH_TEST);
        gl.depthMask(true);
        gl.disable(gl.CULL_FACE);
        gl.useProgram(terrainProg);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, groundTex);
        gl.uniform1i(uTerrain.u_groundTex, 0);
        gl.uniformMatrix4fv(uTerrain.u_vp, false, vp);
        gl.uniform3f(uTerrain.u_camPos, camX, camY, camZ);
        gl.uniform3f(uTerrain.u_sunDir, sunDir[0], sunDir[1], sunDir[2]);
        gl.uniform1f(uTerrain.u_isDay, isDay);
        gl.uniform1f(uTerrain.u_time, t);

        const focusDist = camY / Math.max(Math.sin(pitchRad), 0.28);
        const focusX = camX + Math.sin(yawRad) * focusDist * 0.92;
        const focusZ = camZ - Math.cos(yawRad) * focusDist * 0.92;
        for (let i = 0; i < clipTiers.length; i++) {
            const tier = clipTiers[i];
            const sx = Math.floor(focusX / tier.step) * tier.step;
            const sz = Math.floor(focusZ / tier.step) * tier.step;
            gl.uniform2f(uTerrain.u_snapOrigin, sx, sz);
            gl.uniform1f(uTerrain.u_gridStep, tier.step);
            gl.bindVertexArray(tier.mesh.vao);
            gl.drawElements(gl.TRIANGLES, tier.mesh.count, gl.UNSIGNED_INT, 0);
        }

        // 3. TRUE 3D PERSPECTIVE WATER PLANE
        gl.enable(gl.BLEND);
        gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
        gl.depthMask(false);
        gl.useProgram(waterProg);
        gl.uniformMatrix4fv(uWater.u_vp, false, vp);
        gl.uniform3f(uWater.u_camPos, camX, camY, camZ);
        gl.uniform3f(uWater.u_sunDir, sunDir[0], sunDir[1], sunDir[2]);
        gl.uniform1f(uWater.u_isDay, isDay);
        gl.uniform1f(uWater.u_time, t);
        for (let i = 0; i < waterTiers.length; i++) {
            const tier = waterTiers[i];
            const sx = Math.floor(focusX / tier.step) * tier.step;
            const sz = Math.floor(focusZ / tier.step) * tier.step;
            gl.uniform2f(uWater.u_snapOrigin, sx, sz);
            gl.uniform1f(uWater.u_gridStep, tier.step);
            gl.bindVertexArray(tier.mesh.vao);
            gl.drawElements(gl.TRIANGLES, tier.mesh.count, gl.UNSIGNED_INT, 0);
        }

        // --- FRUSTUM-CULLED CHUNK STREAMING (ONLY BUILDS CHUNKS INSIDE CAMERA CONE!) ---
        const streamSpan = Math.min(4400, Math.max(2200, focusDist * 2.65));
        const cMinX = Math.floor((focusX - streamSpan) / CHUNK_SIZE);
        const cMaxX = Math.floor((focusX + streamSpan) / CHUNK_SIZE);
        const cMinZ = Math.floor((focusZ - streamSpan * 1.25) / CHUNK_SIZE);
        const cMaxZ = Math.floor((focusZ + streamSpan * 0.78) / CHUNK_SIZE);

        let sprCount = 0;
        let shDecalCount = 0;
        const glowDecals = [];
        const visibleHubs = [];

        const fwdXZLen = Math.hypot(cam.fwd[0], cam.fwd[2]) || 1;
        const fxN = cam.fwd[0] / fwdXZLen, fzN = cam.fwd[2] / fwdXZLen;
        const rxN = cam.right[0], rzN = cam.right[2];
        const halfChunk = CHUNK_SIZE * 0.5;
        const padChunk = CHUNK_SIZE * 0.95;

        for (let cz = cMinZ; cz <= cMaxZ; cz++) {
            const cMidZ = cz * CHUNK_SIZE + halfChunk;
            for (let cx = cMinX; cx <= cMaxX; cx++) {
                // Early 2D frustum cone cull before building/visiting chunk (~70% faster startup & panning!)
                const cMidX = cx * CHUNK_SIZE + halfChunk;
                const cdx = cMidX - camX, cdz = cMidZ - camZ;
                const cFwd = cdx * fxN + cdz * fzN;
                if (cFwd < -padChunk || cFwd > 5650) continue;
                const cRight = Math.abs(cdx * rxN + cdz * rzN);
                if (cRight > cFwd * 0.95 + 560) continue;

                let ch = chunkCache.get(cx + ',' + cz);
                if (!ch) ch = buildChunk(cx, cz);

                for (let s = 0; s < ch.settlements.length; s++) {
                    const hub = ch.settlements[s];
                    const dx = hub.x - camX, dz = hub.z - camZ;
                    const fwdDot = dx * fxN + dz * fzN;
                    if (fwdDot < 120 || fwdDot > 5500) continue;
                    visibleHubs.push(hub);
                    if (isDay < 0.5) {
                        const gr = hub.type === 'city' ? 128 : hub.type === 'village' ? 82 : 46;
                        glowDecals.push([hub.x, hub.y, hub.z, gr, 1.55, 0.85, 0.30, hub.type === 'city' ? 0.56 : 0.40]);
                    }
                }

                for (let i = 0; i < ch.sprites.length && sprCount < MAX_SPRITES; i++) {
                    const sp = ch.sprites[i];
                    const dx = sp.x - camX, dz = sp.z - camZ;
                    const fwdDot = dx * fxN + dz * fzN;
                    if (fwdDot < 60 || fwdDot > 5450) continue;
                    const rightDot = Math.abs(dx * rxN + dz * rzN);
                    if (rightDot > fwdDot * 0.92 + 440) continue;

                    const o = sprCount * 12;
                    spriteData[o]     = sp.x;
                    spriteData[o + 1] = sp.y;
                    spriteData[o + 2] = sp.z;
                    spriteData[o + 3] = sp.w;
                    spriteData[o + 4] = sp.uv[0];
                    spriteData[o + 5] = sp.uv[1];
                    spriteData[o + 6] = sp.uv[2];
                    spriteData[o + 7] = sp.uv[3];
                    spriteData[o + 8] = sp.h;
                    spriteData[o + 9] = sp.kind;
                    spriteData[o + 10] = sp.seed;
                    spriteData[o + 11] = sp.flip;
                    sprCount++;

                    if (shDecalCount < MAX_DECALS && fwdDot < 4300) {
                        const dO = shDecalCount * 8;
                        decalData[dO]     = sp.x + sp.shadowR * 0.52;
                        decalData[dO + 1] = sp.y;
                        decalData[dO + 2] = sp.z + sp.shadowR * 0.45;
                        decalData[dO + 3] = sp.shadowR * 1.15;
                        decalData[dO + 4] = isDay > 0.5 ? 0.04 : 0.01;
                        decalData[dO + 5] = isDay > 0.5 ? 0.08 : 0.02;
                        decalData[dO + 6] = isDay > 0.5 ? 0.14 : 0.04;
                        decalData[dO + 7] = isDay > 0.5 ? 0.52 : 0.38;
                        shDecalCount++;
                    }
                }

                for (let b = 0; b < ch.boats.length && sprCount < MAX_SPRITES; b++) {
                    const bt = ch.boats[b];
                    const bx = bt.x + Math.sin(t * 0.18 + bt.seed * 6.0) * 14.0;
                    const bz = bt.z + Math.cos(t * 0.15 + bt.seed * 6.0) * 14.0;
                    const dx = bx - camX, dz = bz - camZ;
                    const fwdDot = dx * fxN + dz * fzN;
                    if (fwdDot < 60 || fwdDot > 5300) continue;
                    const o = sprCount * 12;
                    spriteData[o] = bx; spriteData[o + 1] = 0.2; spriteData[o + 2] = bz;
                    spriteData[o + 3] = bt.h * bt.uv[4];
                    spriteData[o + 4] = bt.uv[0]; spriteData[o + 5] = bt.uv[1]; spriteData[o + 6] = bt.uv[2]; spriteData[o + 7] = bt.uv[3];
                    spriteData[o + 8] = bt.h; spriteData[o + 9] = 3; spriteData[o + 10] = bt.seed; spriteData[o + 11] = bt.vx < 0 ? 1 : 0;
                    sprCount++;
                    if (isDay < 0.5) glowDecals.push([bx, 0.2, bz, 34, 1.4, 0.85, 0.35, 0.44]);
                }
            }
        }

        // Autonomous flying 3D relay drones
        const dronePositions = [];
        for (let i = 0; i < drones.length && sprCount < MAX_SPRITES; i++) {
            const dr = drones[i];
            if (!reducedMotion && !state.paused) {
                dr.ox += dr.vx * dt;
                dr.oz += dr.vz * dt;
            }
            if (dr.oz < -2200) dr.oz += 1950;
            if (dr.oz > -180) dr.oz -= 1950;
            if (dr.ox < -950) dr.ox += 1900;
            if (dr.ox > 950) dr.ox -= 1900;
            const wx = camX + dr.ox;
            const wz = camZ + dr.oz;
            const wy = Math.max(terrainYJS(wx, wz), 0) + dr.alt + Math.sin(t * 1.4 + i) * 3.5;
            dronePositions.push({ x: wx, y: wy, z: wz });
            const o = sprCount * 12;
            spriteData[o] = wx; spriteData[o + 1] = wy; spriteData[o + 2] = wz;
            spriteData[o + 3] = dr.h * dr.uv[4];
            spriteData[o + 4] = dr.uv[0]; spriteData[o + 5] = dr.uv[1]; spriteData[o + 6] = dr.uv[2]; spriteData[o + 7] = dr.uv[3];
            spriteData[o + 8] = dr.h; spriteData[o + 9] = 4; spriteData[o + 10] = dr.seed; spriteData[o + 11] = dr.vx < 0 ? 1 : 0;
            sprCount++;
        }

        // 4. DRAW GROUND SHADOWS & NIGHT HEARTHLIGHT POOLS
        gl.useProgram(decalProg);
        gl.uniformMatrix4fv(uDecal.u_vp, false, vp);
        gl.uniform3f(uDecal.u_camPos, camX, camY, camZ);
        gl.uniform1f(uDecal.u_isDay, isDay);
        gl.bindVertexArray(decalVao);
        if (shDecalCount > 0) {
            gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
            gl.bindBuffer(gl.ARRAY_BUFFER, decalInstBuf);
            gl.bufferSubData(gl.ARRAY_BUFFER, 0, decalData.subarray(0, shDecalCount * 8));
            gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, shDecalCount);
        }
        if (glowDecals.length > 0) {
            const gc = Math.min(glowDecals.length, MAX_DECALS);
            for (let i = 0; i < gc; i++) {
                const g = glowDecals[i];
                const dO = i * 8;
                decalData[dO] = g[0]; decalData[dO+1] = g[1]; decalData[dO+2] = g[2]; decalData[dO+3] = g[3];
                decalData[dO+4] = g[4]; decalData[dO+5] = g[5]; decalData[dO+6] = g[6]; decalData[dO+7] = g[7];
            }
            gl.blendFunc(gl.ONE, gl.ONE);
            gl.bindBuffer(gl.ARRAY_BUFFER, decalInstBuf);
            gl.bufferSubData(gl.ARRAY_BUFFER, 0, decalData.subarray(0, gc * 8));
            gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, gc);
        }

        // 5. DRAW ALL 2D DIORAMA SPRITES AS INSTANCED Y-AXIS 3D BILLBOARDS (1 SINGLE GPU CALL!)
        gl.disable(gl.BLEND);
        gl.depthMask(true);
        gl.useProgram(spriteProg);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, atlasTex);
        gl.uniform1i(uSprite.u_atlasTex, 0);
        gl.uniformMatrix4fv(uSprite.u_vp, false, vp);
        gl.uniform3f(uSprite.u_camRight, cam.right[0], cam.right[1], cam.right[2]);
        gl.uniform3f(uSprite.u_camUp, cam.up[0], cam.up[1], cam.up[2]);
        gl.uniform3f(uSprite.u_camFwd, cam.fwd[0], cam.fwd[1], cam.fwd[2]);
        gl.uniform3f(uSprite.u_camPos, camX, camY, camZ);
        gl.uniform3f(uSprite.u_sunDir, sunDir[0], sunDir[1], sunDir[2]);
        gl.uniform1f(uSprite.u_isDay, isDay);
        gl.uniform1f(uSprite.u_time, t);
        gl.bindVertexArray(spriteVao);
        gl.bindBuffer(gl.ARRAY_BUFFER, spriteInstBuf);
        gl.bufferSubData(gl.ARRAY_BUFFER, 0, spriteData.subarray(0, sprCount * 12));
        gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, sprCount);

        // 6. TRUE 3D SAGGING MESH CABLES & BRIGHT WHITE OPTICAL LASERS
        let lvCount = 0;
        for (let i = 0; i < visibleHubs.length; i++) {
            const a = visibleHubs[i];
            let links = 0;
            for (let j = i + 1; j < visibleHubs.length && links < 2; j++) {
                const b = visibleHubs[j];
                const d = Math.hypot(a.x - b.x, a.z - b.z);
                if (d < 70 || d > 540) continue;
                links++;
                const pulse = hash2(Math.floor(t * 2.2) + i * 7, j * 13) > 0.74;
                const colV = pulse ? (isDay > 0.5 ? 2.4 : 3.2) : (isDay > 0.5 ? 0.62 : 0.42);
                const alpha = pulse ? 0.90 : (isDay > 0.5 ? 0.48 : 0.36);
                const w = pulse ? 1.32 : 0.72;
                const segs = 10;
                for (let k = 0; k < segs; k++) {
                    const u0 = k / segs, u1 = (k + 1) / segs;
                    const x0 = lerp(a.x, b.x, u0), z0 = lerp(a.z, b.z, u0);
                    const x1 = lerp(a.x, b.x, u1), z1 = lerp(a.z, b.z, u1);
                    const y0 = Math.max(lerp(a.y + 10, b.y + 10, u0) - Math.sin(u0 * Math.PI) * 4, terrainYJS(x0, z0) + 6);
                    const y1 = Math.max(lerp(a.y + 10, b.y + 10, u1) - Math.sin(u1 * Math.PI) * 4, terrainYJS(x1, z1) + 6);
                    lvCount = pushRibbon3D(lineVerts, lvCount, x0, y0, z0, x1, y1, z1, cam.right, w, colV, colV, colV, alpha);
                }
            }
        }

        laserTimer -= dt;
        if (laserTimer <= 0 && visibleHubs.length >= 2) {
            laserTimer = 0.32 + Math.random() * 0.52;
            const a = visibleHubs[Math.floor(Math.random() * visibleHubs.length)];
            const useDrone = Math.random() < 0.35 && dronePositions.length > 0;
            const b = useDrone
                ? dronePositions[Math.floor(Math.random() * dronePositions.length)]
                : visibleHubs[Math.floor(Math.random() * visibleHubs.length)];
            if (b !== a && Math.hypot(a.x - b.x, a.z - b.z) < 950) {
                lasers.push({
                    ax: a.x, ay: a.y + 16, az: a.z,
                    bx: b.x, by: b.y + (useDrone ? 2 : 16), bz: b.z,
                    life: 0, maxLife: 0.24 + Math.random() * 0.16,
                });
            }
        }
        for (let i = lasers.length - 1; i >= 0; i--) {
            const l = lasers[i];
            l.life += dt;
            if (l.life >= l.maxLife) { lasers.splice(i, 1); continue; }
            const env = Math.sin((l.life / l.maxLife) * Math.PI);
            const bright = 4.2 * env;
            lvCount = pushRibbon3D(lineVerts, lvCount, l.ax, l.ay, l.az, l.bx, l.by, l.bz, cam.right, 1.95 * env, bright, bright, bright, env);
        }

        if (lvCount > 0) {
            gl.enable(gl.BLEND);
            gl.blendFunc(gl.SRC_ALPHA, gl.ONE);
            gl.depthMask(false);
            gl.useProgram(lineProg);
            gl.uniformMatrix4fv(uLine.u_vp, false, vp);
            gl.bindVertexArray(lineVao);
            gl.bindBuffer(gl.ARRAY_BUFFER, lineBuf);
            gl.bufferSubData(gl.ARRAY_BUFFER, 0, lineVerts.subarray(0, lvCount * 7));
            gl.drawArrays(gl.TRIANGLES, 0, lvCount);
        }

        // 6B. DOWNWARD-LOOKING TRANSLUCENT 3D VOLUMETRIC CLOUD DECK
        gl.disable(gl.DEPTH_TEST);
        gl.enable(gl.BLEND);
        gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
        gl.depthMask(false);
        gl.useProgram(cloudDeckProg);
        gl.bindVertexArray(emptyVao);
        gl.uniformMatrix4fv(uCloudDk.u_invVP, false, invVP);
        gl.uniform3f(uCloudDk.u_camPos, camX, camY, camZ);
        gl.uniform3f(uCloudDk.u_sunDir, sunDir[0], sunDir[1], sunDir[2]);
        gl.uniform1f(uCloudDk.u_isDay, isDay);
        gl.uniform1f(uCloudDk.u_time, t);
        gl.drawArrays(gl.TRIANGLES, 0, 3);

        // 7. FULLSCREEN GPU POST-PROCESSING (TILT-SHIFT DoF, BLOOM, ACES, CURVED-GLASS CRT!)
        gl.bindFramebuffer(gl.FRAMEBUFFER, null);
        gl.viewport(0, 0, width, height);
        gl.disable(gl.DEPTH_TEST);
        gl.disable(gl.BLEND);
        gl.useProgram(postProg);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D, fboTex);
        gl.uniform1i(uPost.u_sceneTex, 0);
        gl.uniform2f(uPost.u_resolution, width, height);
        gl.uniform1f(uPost.u_time, t);
        gl.uniform1f(uPost.u_isDay, isDay);
        gl.uniform1f(uPost.u_crtEnabled, state.crtEnabled ? 1.0 : 0.0);
        gl.uniform1f(uPost.u_dofEnabled, state.dofEnabled ? 1.0 : 0.0);
        gl.uniform1f(uPost.u_glitchScale, glitchScale);
        gl.bindVertexArray(emptyVao);
        gl.drawArrays(gl.TRIANGLES, 0, 3);

        if (!reducedMotion) requestAnimationFrame(frame);
    }

    let started = false;
    function boot() {
        if (started) return;
        started = true;
        requestAnimationFrame(frame);
    }
    const poll = setInterval(() => {
        if (assetsLoaded >= 2) { clearInterval(poll); boot(); }
    }, 8);
    setTimeout(() => { clearInterval(poll); boot(); }, 80);
})();
