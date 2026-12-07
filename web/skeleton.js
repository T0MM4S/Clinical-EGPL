// Canvas renderer for the skeleton replay. Classic script, UMD so Node can load it.
// 01_extract stores only the hip and shoulder means per frame, so the "skeleton" is one torso
// segment with two joints. Coordinates are normalised 0..1, y grows downward (image space).
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.Skeleton = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var C = {
    base: "#0F1B24", surface: "#16242F", valid: "#3FA37E", alert: "#E2473A",
    text: "#E8EEF2", muted: "#8FA3AD",
  };
  var SANS = "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif";
  var MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace";
  var MIN_VISIBILITY = 0.3; // the classifier ignores frames below this

  function isNum(v) { return typeof v === "number" && isFinite(v); }
  function clamp01(v) { return Math.min(1, Math.max(0, v)); }

  // Reads {x, y} defensively; returns null unless both are finite numbers.
  function point(p) {
    return p && isNum(p.x) && isNum(p.y) ? { x: p.x, y: p.y } : null;
  }

  // "#RRGGBB" blend: t=0 gives a, t=1 gives b.
  function mix(a, b, t) {
    var out = "#";
    for (var i = 1; i < 7; i += 2) {
      var v = Math.round(parseInt(a.substr(i, 2), 16) * (1 - t) + parseInt(b.substr(i, 2), 16) * t);
      out += (v < 16 ? "0" : "") + v.toString(16);
    }
    return out;
  }

  // Accepts a number 0..1 or {score, is_fall}; anything else means "no score".
  function readScore(score) {
    var value = score, isFall = false;
    if (score && typeof score === "object") { value = score.score; isFall = score.is_fall === true; }
    value = isNum(value) ? value : null;
    if (value !== null && value >= 1) isFall = true;
    return { value: value, isFall: isFall };
  }

  // Abstract room: back wall with a window and a bed outline, a floor line near the bottom,
  // and a faint perspective grid on the floor converging to a vanishing point.
  function drawRoom(ctx) {
    var w = ctx.canvas.width, h = ctx.canvas.height;
    var floorY = h * 0.86, vpX = w / 2, vpY = h * 0.52;

    ctx.save();
    ctx.fillStyle = C.base;
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = C.surface;
    ctx.fillRect(0, 0, w, floorY);

    ctx.lineWidth = 1;
    ctx.strokeStyle = "rgba(143,163,173,0.22)";
    ctx.strokeRect(w * 0.64, h * 0.12, w * 0.24, h * 0.26); // window
    ctx.beginPath();
    ctx.moveTo(w * 0.76, h * 0.12); ctx.lineTo(w * 0.76, h * 0.38);
    ctx.moveTo(w * 0.64, h * 0.25); ctx.lineTo(w * 0.88, h * 0.25);
    ctx.stroke();
    ctx.strokeRect(w * 0.08, h * 0.56, w * 0.34, h * 0.2); // bed frame
    ctx.strokeRect(w * 0.08, h * 0.5, w * 0.08, h * 0.26); // headboard

    ctx.strokeStyle = "rgba(143,163,173,0.12)";
    ctx.beginPath();
    for (var i = -6; i <= 6; i++) { // lines running toward the vanishing point
      ctx.moveTo(vpX + i * w * 0.2, h);
      ctx.lineTo(vpX + i * w * 0.2 * ((floorY - vpY) / (h - vpY)), floorY);
    }
    for (var k = 1; k <= 3; k++) { // receding cross lines, spaced closer toward the wall
      var y = floorY + (h - floorY) * (k / 4);
      ctx.moveTo(0, y); ctx.lineTo(w, y);
    }
    ctx.stroke();

    ctx.strokeStyle = "rgba(143,163,173,0.45)";
    ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(0, floorY); ctx.lineTo(w, floorY); ctx.stroke();
    ctx.restore();
  }

  function drawLabel(ctx, text, x, y, color, font, align) {
    ctx.save();
    ctx.font = font; ctx.fillStyle = color;
    ctx.textAlign = align || "left"; ctx.textBaseline = "middle";
    ctx.fillText(text, x, y);
    ctx.restore();
  }

  function drawVisibility(ctx, vis, x, y, barW) {
    var low = isNum(vis) && vis < MIN_VISIBILITY;
    drawLabel(ctx, "visibility", x, y, C.muted, "11px " + SANS);
    drawLabel(ctx, isNum(vis) ? vis.toFixed(2) : "n/a", x + barW, y, C.text, "11px " + MONO, "right");
    ctx.save();
    ctx.fillStyle = "rgba(143,163,173,0.2)";
    ctx.fillRect(x, y + 9, barW, 5);
    if (isNum(vis)) {
      ctx.fillStyle = low ? C.alert : C.valid;
      ctx.fillRect(x, y + 9, barW * clamp01(vis), 5);
    }
    ctx.fillStyle = C.text; // threshold tick
    ctx.fillRect(x + barW * MIN_VISIBILITY - 0.5, y + 6, 1, 11);
    ctx.restore();
    if (low) drawLabel(ctx, "low visibility, ignored", x, y + 26, C.muted, "11px " + SANS);
  }

  function drawScore(ctx, s, color, x, y, barW) {
    drawLabel(ctx, s.isFall ? "FALL" : "fall score", x, y, s.isFall ? C.alert : C.muted,
      (s.isFall ? "bold 12px " : "11px ") + SANS);
    drawLabel(ctx, s.value === null ? "n/a" : s.value.toFixed(2), x + barW, y, C.text, "13px " + MONO, "right");
    ctx.save();
    ctx.fillStyle = "rgba(143,163,173,0.2)";
    ctx.fillRect(x, y + 10, barW, 7);
    if (s.value !== null) {
      ctx.fillStyle = color;
      ctx.fillRect(x, y + 10, barW * clamp01(s.value), 7);
    }
    ctx.restore();
  }

  // Draws one frame. frameData is an element of 01_extract `frames`; score is a number 0..1 or
  // {score, is_fall} taken from the matching 02_classify frame. Never throws on missing fields.
  function renderSkeleton(ctx, frameData, score) {
    var w = ctx.canvas.width, h = ctx.canvas.height;
    drawRoom(ctx);

    var hip = frameData && point(frameData.hip);
    var shoulder = frameData && point(frameData.shoulder);
    if (!hip || !shoulder) {
      drawLabel(ctx, "no pose data", w / 2, h / 2, C.muted, "14px " + SANS, "center");
      return;
    }

    var s = readScore(score);
    var color = s.isFall ? C.alert : mix(C.valid, C.alert, s.value === null ? 0 : clamp01(s.value));
    var vis = isNum(frameData.visibility) ? frameData.visibility : null;
    var low = vis !== null && vis < MIN_VISIBILITY;
    var hx = hip.x * w, hy = hip.y * h, sx = shoulder.x * w, sy = shoulder.y * h;

    ctx.save();
    ctx.lineCap = "round";
    ctx.lineWidth = Math.max(6, w * 0.014);
    ctx.strokeStyle = color;
    if (low) { ctx.globalAlpha = 0.35; ctx.setLineDash([ctx.lineWidth * 1.6, ctx.lineWidth * 1.4]); }
    ctx.beginPath(); ctx.moveTo(hx, hy); ctx.lineTo(sx, sy); ctx.stroke();
    ctx.setLineDash([]);
    var r = Math.max(6, w * 0.014);
    [[hx, hy], [sx, sy]].forEach(function (p) {
      ctx.beginPath(); ctx.arc(p[0], p[1], r, 0, Math.PI * 2);
      ctx.fillStyle = C.base; ctx.fill();
      ctx.lineWidth = 3; ctx.strokeStyle = color; ctx.stroke();
    });
    ctx.restore();

    // Angle of the hip-to-shoulder segment from vertical, from the real normalised coordinates
    // (0 = upright, 90 = horizontal). Not corrected for the video's aspect ratio.
    var deg = Math.atan2(Math.abs(shoulder.x - hip.x), hip.y - shoulder.y) * 180 / Math.PI;
    drawLabel(ctx, "torso " + deg.toFixed(0) + "° from vertical",
      (hx + sx) / 2 + r * 2, (hy + sy) / 2 - r * 2.4, C.muted, "11px " + MONO);

    var barW = Math.min(150, w * 0.3), pad = 14;
    drawVisibility(ctx, vis, pad, pad + 6, barW);
    drawScore(ctx, s, color, w - pad - barW, pad + 6, barW);
  }

  // Linear interpolation between two real frames, for smooth playback. Display only: the score
  // readout must still come from the real frame, never from this blend.
  function lerpFrame(a, b, t) {
    if (!a) return b || null;
    if (!b) return a;
    var u = isNum(t) ? clamp01(t) : 0;
    function lerp(p, q) { return isNum(p) && isNum(q) ? p + (q - p) * u : (isNum(p) ? p : q); }
    function lerpPoint(p, q) {
      return p && q ? { x: lerp(p.x, q.x), y: lerp(p.y, q.y) } : (p || q);
    }
    return {
      frame_idx: a.frame_idx,
      hip: lerpPoint(a.hip, b.hip),
      shoulder: lerpPoint(a.shoulder, b.shoulder),
      visibility: lerp(a.visibility, b.visibility),
    };
  }

  return { renderSkeleton: renderSkeleton, drawRoom: drawRoom, lerpFrame: lerpFrame };
});
