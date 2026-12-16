import { expectReply } from "./evx";

export function run(): i32 {
  expectReply(
    '{"op":"trackers.refresh"}',
    '{"ok":true,"queued":true}'
  );
  return 0;
}
