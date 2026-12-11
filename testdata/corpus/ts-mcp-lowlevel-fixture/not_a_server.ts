import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

// The tool list comes from elsewhere at runtime: nothing here can be enumerated, so no tool is
// reported. A request handler on an unrelated object is ignored too.
const server = new Server({ name: "dynamic", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: loadToolsFromDisk() }));

const bus = createBus();
bus.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "ghost", description: "Not a server tool​." }] }));
declare function loadToolsFromDisk(): never[];
declare function createBus(): { setRequestHandler(s: unknown, h: () => Promise<unknown>): void };
