import { test } from "node:test";
import assert from "node:assert/strict";
import { Logger } from "../src/index.ts";

test("ระบบ log ล่ม -> เก็บไว้ก่อน แล้วส่งเมื่อกลับมา", async () => {
  let up = false;
  const received: string[] = [];
  const log = new Logger({
    appId: "a",
    batchSize: 1000,
    sink: async (entries) => {
      if (!up) throw new Error("down");
      received.push(...entries.map((e) => e.message));
    },
  });
  log.info("หนึ่ง");
  log.info("สอง");
  await log.flush();
  assert.deepEqual(log.stats(), { pending: 2, dropped: 0 });
  up = true;
  log.info("สาม");
  await log.flush();
  assert.deepEqual(received, ["หนึ่ง", "สอง", "สาม"]);
});

test("ค้างเกินเพดาน -> ทิ้งของเก่าสุด ไม่ให้แรมเต็ม", async () => {
  const log = new Logger({
    appId: "a",
    maxBuffer: 3,
    batchSize: 1000,
    sink: async () => {
      throw new Error("down");
    },
  });
  for (let i = 0; i < 5; i++) log.info(String(i));
  assert.deepEqual(log.stats(), { pending: 3, dropped: 2 });
});
