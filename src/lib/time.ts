export function getReducedTimePrecision(time = Date.now(), roundFunction = Math.trunc): number {
  return secondsToMs(msToSeconds(time, roundFunction));
}

export function msToSeconds(ms: number, roundFunction = Math.trunc): number {
  return roundFunction(ms / 1000);
}

export function secondsToMs(seconds: number): number {
  return seconds * 1000;
}
