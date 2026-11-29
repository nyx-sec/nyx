import * as fs from "fs";

async function upload(body: fs.ReadStream): Promise<string> {
  return "ok";
}

// The stream is destroyed in the finally clause on every path, including
// the handler that rethrows.  The destroy call is the release, not a use of
// a closed stream.
export async function exportFile(filePath: string): Promise<string> {
  let readStream: fs.ReadStream | undefined;
  try {
    readStream = fs.createReadStream(filePath);
    return await upload(readStream);
  } catch (error) {
    console.error("upload failed");
    throw error;
  } finally {
    if (readStream) {
      readStream.destroy();
    }
  }
}
