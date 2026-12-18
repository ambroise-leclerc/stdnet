// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The real WebFront.js (github.com/ambroise-leclerc/WebFront, js/core) against the WebFront peer of the embedded
// profile (#6), in Node (22 or later: WebSocket and crypto are globals).
//
//   node webfront_peer.mjs WebFront.js path/to/stdnet_embedded_webfront_demo
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const [script, demo] = process.argv.slice(2);
const server = spawn(demo, [script], { stdio: ["pipe", "pipe", "inherit"] });
const port = await new Promise((resolve, reject) => {
    server.stdout.once("data", data => resolve(Number.parseInt(String(data), 10)));
    server.once("exit", code => reject(new Error(`the demo exited with ${code}`)));
});
const watchdog = setTimeout(() => { console.error("webfront peer: timeout"); server.kill(); process.exit(1); }, 20000);
let failures = 0;
const check = (ok, what) => { if (!ok) { ++failures; console.error(`FAILED: ${what}`); } };
const rejects = async (promise, code, what) => {
    try { await promise; check(false, `${what} resolved`); } catch (error) { check(error.code === code, `${what}: ${error.code} ${error.message}`); }
};

// The part calls tick(n) from the start; the test replaces it below.
globalThis.tick = () => {};
// What a page served by the part sees: WebFront.js computes ws://<host>/ from the location.
globalThis.location = { protocol: "http:", host: `127.0.0.1:${port}`, pathname: "/", origin: `http://127.0.0.1:${port}` };
vm.runInThisContext(readFileSync(script, "utf8"), { filename: "WebFront.js" });
const webFront = globalThis.webFront;
await webFront.ready;

// The page served by the part, and its script.
const page = await (await fetch(`http://127.0.0.1:${port}/`)).text();
check(page.includes("<script src=\"WebFront.js\">"), "the page");
const served = await (await fetch(`http://127.0.0.1:${port}/WebFront.js`)).text();
check(served === readFileSync(script, "utf8"), "the script");

check(await webFront.cppFunction("add")(2, 3) === 5, "add(2, 3)");
check(await webFront.cppFunction("add")(0.5, -1e300) === -1e300, "add of doubles");
check(await webFront.cppFunction("greet")("ESP32") === "hello ESP32", "greet");
const long = "é".repeat(200); // 400 bytes of UTF-8: a 16-bit string both ways
check(await webFront.cppFunction("greet")(long) === `hello ${long}`, "a long string");
check(await webFront.cppFunction("nothing")() === undefined, "no value");
check(await webFront.cppFunction("flags")(true, 1, "s", null, undefined) === "bnt--", "booleans, numbers, strings, null");
check(await webFront.cppFunction("toggle")() === true && await webFront.cppFunction("led")() === true, "state");
check(typeof await webFront.cppFunction("uptime")() === "number", "uptime");
await rejects(webFront.cppFunction("missing")(), "webfront.notFound", "an unknown function");
await rejects(webFront.cppFunction("add")("x"), "demo.type", "the function's own exception");
await rejects(webFront.cppFunction("add")([1, 2]), "webfront.malformed", "a tuple, outside the subset");
// Calls in flight together.
const sums = await Promise.all(Array.from({ length: 20 }, (_, i) => webFront.cppFunction("add")(i, i)));
check(sums.every((s, i) => s === 2 * i), "twenty calls at once");
// The part calls the page.
const pushed = await new Promise(resolve => { globalThis.tick = n => resolve(n); });
check(Number.isInteger(pushed) && pushed > 0, "tick(n) from the part");

clearTimeout(watchdog);
webFront.socket.close();
server.stdin.end();
console.log(failures === 0 ? "webfront peer: all passed" : `webfront peer: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
