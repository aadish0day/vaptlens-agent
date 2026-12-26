/* reading order of a 12-column grid, and repacking it after a button move */
export function byPosition(a, b) {
  return a.y - b.y || a.x - b.x;
}
export function inGridOrder(widgets, layout) {
  var at = {};
  layout.forEach(function (l) {
    at[l.i] = l;
  });
  var end = { x: 0, y: Infinity };
  return widgets.slice().sort(function (a, b) {
    return byPosition(at[a.i] || end, at[b.i] || end) || 0;
  });
}
/* Place each item, in order, as high then as far left as it fits, never ahead of the item before it,
   so visual order equals list order. Widths that don't add up to 12 can still leave a gap. */
export function packLayout(order) {
  var heights = new Array(12).fill(0),
    lastY = 0,
    lastX = -1;
  return order.map(function (l) {
    var best = null;
    for (var x = 0; x <= 12 - l.w; x++) {
      var y = Math.max(lastY, ...heights.slice(x, x + l.w));
      if (y === lastY && x <= lastX) continue;
      if (!best || y < best.y) best = { x: x, y: y };
    }
    if (!best) best = { x: 0, y: Math.max(...heights) };
    heights.fill(best.y + l.h, best.x, best.x + l.w);
    lastX = best.x;
    lastY = best.y;
    return Object.assign({}, l, best);
  });
}
