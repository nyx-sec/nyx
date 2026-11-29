import * as fs from "fs";

// The stream is destroyed, then piped: a use after close.
export function copyFile(src: string, out: fs.WriteStream): void {
  const readStream = fs.createReadStream(src);
  readStream.destroy();
  readStream.pipe(out);
}
