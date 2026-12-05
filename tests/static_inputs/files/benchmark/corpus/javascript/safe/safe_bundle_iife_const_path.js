const express = require('express');
const fs = require('fs');
const app = express();

// Webpack-style runtime: one wrapper IIFE holds every module body, so the
// wrapper call carries every field read of the bundle.
function runBundle(env, target) {
  (function () {
    fs.readFileSync(target);
    function m0(t) { return [t, env.m0_a, env.m0_b, env.m0_c]; }
    function m1(t) { return [t, env.m1_a, env.m1_b, env.m1_c]; }
    function m2(t) { return [t, env.m2_a, env.m2_b, env.m2_c]; }
    function m3(t) { return [t, env.m3_a, env.m3_b, env.m3_c]; }
    function m4(t) { return [t, env.m4_a, env.m4_b, env.m4_c]; }
    function m5(t) { return [t, env.m5_a, env.m5_b, env.m5_c]; }
    function m6(t) { return [t, env.m6_a, env.m6_b, env.m6_c]; }
    function m7(t) { return [t, env.m7_a, env.m7_b, env.m7_c]; }
    function m8(t) { return [t, env.m8_a, env.m8_b, env.m8_c]; }
    function m9(t) { return [t, env.m9_a, env.m9_b, env.m9_c]; }
    function m10(t) { return [t, env.m10_a, env.m10_b, env.m10_c]; }
    function m11(t) { return [t, env.m11_a, env.m11_b, env.m11_c]; }
    function m12(t) { return [t, env.m12_a, env.m12_b, env.m12_c]; }
    function m13(t) { return [t, env.m13_a, env.m13_b, env.m13_c]; }
    function m14(t) { return [t, env.m14_a, env.m14_b, env.m14_c]; }
    function m15(t) { return [t, env.m15_a, env.m15_b, env.m15_c]; }
    function m16(t) { return [t, env.m16_a, env.m16_b, env.m16_c]; }
    function m17(t) { return [t, env.m17_a, env.m17_b, env.m17_c]; }
    function m18(t) { return [t, env.m18_a, env.m18_b, env.m18_c]; }
    function m19(t) { return [t, env.m19_a, env.m19_b, env.m19_c]; }
    function m20(t) { return [t, env.m20_a, env.m20_b, env.m20_c]; }
    function m21(t) { return [t, env.m21_a, env.m21_b, env.m21_c]; }
    function m22(t) { return [t, env.m22_a, env.m22_b, env.m22_c]; }
    function m23(t) { return [t, env.m23_a, env.m23_b, env.m23_c]; }
  })();
}

app.get('/run', (req, res) => {
  const target = '/srv/app/index.html';
  runBundle({ m0_a: 1 }, target);
  res.send('ok');
});
