// The EVX broker exchanges bounded UTF-8 JSON messages.
@external("evx", "call")
declare function call(input: usize, length: i32, output: usize, capacity: i32): i32;

const input = memory.data(4096);
const output = memory.data(4096);

function writeInput(text: string): i32 {
  if (String.UTF8.byteLength(text) > 4096) unreachable();
  return <i32>String.UTF8.encodeUnsafe(changetype<usize>(text), text.length, input);
}

// Compare exact bytes without allocating a string for the reply.
export function expectReply(message: string, expected: string): void {
  const size = call(input, writeInput(message), output, 4096);
  if (size != writeInput(expected) || memory.compare(output, input, size) != 0) {
    unreachable();
  }
}

// Inspect the reply yourself, including any broker error. The stub runtime
// retains allocated strings for the lifetime of this invocation.
export function request(message: string): string {
  const size = call(input, writeInput(message), output, 4096);
  if (size < 0 || size > 4096) unreachable();
  return String.UTF8.decodeUnsafe(output, size);
}
