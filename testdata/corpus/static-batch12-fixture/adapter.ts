export async function run(client: any, name: string, args: object) {
  const result = await client.callTool({ name, arguments: args });
  return result.content;
}
