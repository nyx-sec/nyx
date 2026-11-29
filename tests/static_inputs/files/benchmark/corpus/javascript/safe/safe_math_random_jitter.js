// Math.random() only spreads retry times, samples log lines and shuffles a
// display list. Nothing here needs unpredictable values.
function retryLater(fn) {
  setTimeout(fn, 15 * 1000 + Math.random() * 5 * 60 * 1000);
}

function maybeSample(event, sink) {
  if (Math.random() < 0.1) {
    sink.push(event);
  }
}

function shuffled(items) {
  return [...items].sort(() => Math.random() - 0.5).length;
}

module.exports = { retryLater, maybeSample, shuffled };
