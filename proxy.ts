import { createHash, timingSafeEqual } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

const digest = (input: Buffer) => createHash("sha256").update(input).digest();

export function proxy(request: NextRequest) {
  if (process.env.RENDER !== "true" && process.env.JAKARTA1_PREVIEW !== "1") {
    return NextResponse.next();
  }
  const privateHeaders = { "Cache-Control": "private, no-store", "X-Robots-Tag": "noindex" };
  const user = process.env.JAKARTA1_PREVIEW_USER;
  const password = process.env.JAKARTA1_PREVIEW_PASSWORD;
  if (!user || user.includes(":") || !password || password.length < 24) {
    return new NextResponse("Preview belum dikonfigurasi.", { status: 503, headers: privateHeaders });
  }
  const auth = /^Basic ([a-zA-Z0-9+/]+={0,2})$/i.exec(request.headers.get("authorization") ?? "");
  if (
    !auth ||
    !timingSafeEqual(digest(Buffer.from(auth[1], "base64")), digest(Buffer.from(`${user}:${password}`)))
  ) {
    return new NextResponse("Masuk untuk membuka versi uji.", {
      status: 401,
      headers: { ...privateHeaders, "WWW-Authenticate": 'Basic realm="Jakarta 1 Preview", charset="UTF-8"' },
    });
  }
  return NextResponse.next({ headers: privateHeaders });
}
