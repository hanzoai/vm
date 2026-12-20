import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { Sandbox } from "../../src/sandbox";

const MOCK_BIN = `bun ${resolve(import.meta.dir, "mock-vm.ts")}`;

describe("pause, resume and snapshot", () => {
	let sb: Sandbox;

	beforeAll(async () => {
		sb = await Sandbox.start({ bin: MOCK_BIN });
	}, 10_000);

	afterAll(async () => {
		await sb?.stop();
	}, 5_000);

	test("a new guest runs and can be paused", async () => {
		expect(await sb.state()).toEqual({
			state: "running",
			canPause: true,
			canResume: false,
		});
	});

	test("pause stops it and resume continues it", async () => {
		await sb.pause();
		expect(await sb.state()).toEqual({
			state: "paused",
			canPause: false,
			canResume: true,
		});
		await sb.resume();
		expect((await sb.state()).state).toBe("running");
	});

	test("snapshot leaves the guest paused", async () => {
		await sb.snapshot("/snap/a");
		expect((await sb.state()).state).toBe("paused");
		await sb.resume();
		expect((await sb.state()).state).toBe("running");
	});
});
