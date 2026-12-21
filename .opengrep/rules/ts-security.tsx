// Test cases for ts-security.yaml (run with `task lint:sast:test`).

export function Unsafe(props: { html: string }) {
  // ruleid: pentmax.ts.raw-html-sink
  return <div dangerouslySetInnerHTML={{ __html: props.html }} />;
}

export function Safe(props: { text: string }) {
  // ok: pentmax.ts.raw-html-sink
  return <div>{props.text}</div>;
}

export function sinks(el: HTMLElement, s: string) {
  // ruleid: pentmax.ts.raw-html-sink
  el.innerHTML = s;
  // ruleid: pentmax.ts.raw-html-sink
  el.insertAdjacentHTML("beforeend", s);
  // ok: pentmax.ts.raw-html-sink
  el.textContent = s;
  // ruleid: pentmax.ts.dynamic-code
  eval(s);
  // ruleid: pentmax.ts.dynamic-code
  new Function(s);
  // ruleid: pentmax.ts.dynamic-code
  setTimeout("alert(1)", 10);
  // ok: pentmax.ts.dynamic-code
  setTimeout(() => undefined, 10);
}

export async function requests() {
  // ruleid: pentmax.ts.cross-origin-credentials
  await fetch("/x", { method: "GET", credentials: "include" });
  // ok: pentmax.ts.cross-origin-credentials
  await fetch("/x", { credentials: "same-origin" });
  // ruleid: pentmax.ts.web-storage
  localStorage.setItem("token", "x");
}
