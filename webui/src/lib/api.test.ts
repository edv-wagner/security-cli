import { http, HttpResponse } from "msw";
import { server } from "@/test/server";
import { api, ApiError, artifactUrl } from "./api";

describe("api client", () => {
  it("sends the CSRF header and JSON on writes, nothing special on reads", async () => {
    let post: Headers | undefined, get: Headers | undefined, body: unknown;
    server.use(
      http.post("*/api/v1/x", async ({ request }) => { post = request.headers; body = await request.json(); return HttpResponse.json({ ok: true }); }),
      http.get("*/api/v1/x", ({ request }) => { get = request.headers; return HttpResponse.json({ ok: true }); }),
    );
    await api.post("/x", { a: 1 });
    await api.get("/x");
    expect(post?.get("x-secaudit-csrf")).toBe("1");
    expect(post?.get("content-type")).toBe("application/json");
    expect(body).toEqual({ a: 1 });
    expect(get?.get("x-secaudit-csrf")).toBeNull();
  });

  it("serialises query params and skips empty ones", async () => {
    let url = "";
    server.use(http.get("*/api/v1/q", ({ request }) => { url = request.url; return HttpResponse.json({}); }));
    await api.get("/q", { a: "1", b: undefined, c: "", d: [1, 2], e: false });
    expect(new URL(url).search).toBe("?a=1&d=1&d=2&e=false");
  });

  it("maps the error body to ApiError with field errors", async () => {
    server.use(http.put("*/api/v1/c", () => HttpResponse.json({ error: { code: "validation", message: "bad", errors: [{ loc: "scope.allow", msg: "empty" }] } }, { status: 422 })));
    const e = await api.put("/c", {}).catch((x) => x as ApiError);
    expect(e).toBeInstanceOf(ApiError);
    expect(e).toMatchObject({ status: 422, code: "validation", message: "bad", errors: [{ loc: "scope.allow", msg: "empty" }] });
  });

  it("survives non-JSON error bodies and network failures", async () => {
    server.use(http.get("*/api/v1/h", () => new HttpResponse("<html>boom</html>", { status: 502 })));
    await expect(api.get("/h")).rejects.toMatchObject({ status: 502 });
    server.use(http.get("*/api/v1/n", () => HttpResponse.error()));
    await expect(api.get("/n")).rejects.toMatchObject({ status: 0, code: "network" });
  });

  it("builds artifact URLs", () => {
    expect(artifactUrl("R1", "report/report.html", "shop", true)).toBe("/api/v1/runs/R1/artifacts/report/report.html?app=shop&download=true");
  });
});
