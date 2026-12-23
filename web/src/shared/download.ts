/** The file name of a download from the response ("acme-v3-preview-de.pdf"), or a fallback. */
export function attachmentName(response: Response, fallback: string): string {
  const m = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "");
  return m?.[1] ?? fallback;
}

/** Saves a downloaded file through a temporary link. */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 0);
}
