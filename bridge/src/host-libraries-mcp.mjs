import {deferredStdio} from "./standby.mjs";
import {McpServer, StdioServerTransport as SdkTransport, z} from "../vendor/runtime.mjs";
export {McpServer,z};
export class StdioServerTransport extends SdkTransport {
  constructor(...args){super(...(args.length?args:deferredStdio()));}
}
