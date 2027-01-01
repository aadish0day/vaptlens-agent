/* run fn in a task of its own, after the page has had a turn (input, paint). A message, not setTimeout: a hidden tab
   holds timers back to once a second or less, which would stretch a sliced import to minutes. Node and workers
   (tests, the server's derive worker) use setTimeout */
var nextQ: any[] = [],
  nextCh: any = null;
export function nextTask(fn) {
  if (typeof document === "undefined" || typeof MessageChannel === "undefined") {
    setTimeout(fn, 0);
    return;
  }
  if (!nextCh) {
    nextCh = new MessageChannel();
    nextCh.port1.onmessage = function () {
      var f = nextQ.shift();
      if (f) f();
    };
  }
  nextQ.push(fn);
  nextCh.port2.postMessage(0);
}
