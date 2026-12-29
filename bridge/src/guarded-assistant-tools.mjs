import { createAssistant, ownerOf } from "./guarded-assistant.mjs";

export function assistantContext({ desktopOnly, runtime, assertSender, readAccounts, checkAccounts, route, policy }) {
  return async extra => {
    runtime.assertCurrent();
    if (!desktopOnly) throw Object.assign(new Error("The assistant requires a verified Codex Desktop caller."),
      {code:"ASSISTANT_DESKTOP_CALLER_REQUIRED",sent:false});
    const sender = await assertSender(extra?._meta);
    const accounts = readAccounts();
    const folder = route(sender.cwd,sender.cwd);
    const owner = ownerOf(sender,accounts,folder);
    const binding = policy.capture(folder.sender,"Protected assistant project");
    return {
      owner,cwd:folder.sender,
      async check(beforeSend) {
        runtime.assertCurrent();
        policy.recheck(binding,"Protected assistant project");
        checkAccounts(accounts);
        const current = beforeSend ? await assertSender(extra?._meta) : sender;
        if (current.turnId !== sender.turnId ||
            ownerOf(current,accounts,route(current.cwd,current.cwd)) !== owner)
          throw Object.assign(new Error("Caller changed."),{code:"ASSISTANT_CONTEXT_CHANGED"});
        if (beforeSend) checkAccounts(accounts);
      }
    };
  };
}

export function registerAssistant(register,z,options) {
  const assistant = createAssistant({context:options.context??assistantContext(options)});
  const requestId = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
    .describe("Use one lowercase UUID v4 per task. Keep it when checking the result.");
  const waitSec = z.number().int().min(0).max(45).optional().describe("Maximum seconds to wait in this call.");
  function response(value) {
    const trouble = ["blocked","unknown"].includes(value.status);
    const text = value.status === "completed" ? value.text :
      trouble ? value.code + " - " + value.reason :
      "Protected assistant " + value.status + ". Check read_guarded_claude with this request ID. Do not submit again.";
    return {content:[{type:"text",text:text+"\nRequest ID: "+value.requestId}], structuredContent:value,
      ...(trouble ? {isError:true,structuredContent:{...value,preflight:{code:value.code,
        message:value.reason,deliveryState:value.deliveryState,sent:value.deliveryState==="not_sent"?false:null}}} : {})};
  }
  register("ask_guarded_claude", {
    title:"Ask the protected Claude assistant",
    description:"Ask the protected text assistant directly. " +
      "Runs under Claude Guard in the verified calling project, without file tools or additional MCP servers. " +
      "The first call starts it. Later calls from the same verified conversation can reuse it. " +
      "Never use this to contact or replace a Desktop conversation. For a pending task call read_guarded_claude with its original ID.",
    inputSchema:{requestId,task:z.string().min(1).max(12000).describe("Text for the assistant. Omit secrets."),waitSec},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:true}
  },async(args,extra)=>response(await assistant.submit(args,extra)));
  register("start_guarded_claude_conversation", {
    title:"New protected Claude Code conversation",
    description:"Start a fresh, private text conversation using the Guard-protected local Claude Code CLI. " +
      "The conversation has no file tools or persistence. Continue with ask_guarded_claude from this same source. " +
      "This does not create a Claude Desktop chat. The idle assistant closes after 60 seconds.",
    inputSchema:{requestId,task:z.string().min(1).max(12000),waitSec},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:true}
  },async(args,extra)=>response(await assistant.start(args,extra)));
  register("read_guarded_claude", {
    title:"Read a protected assistant reply",
    description:"Read the result of ask_guarded_claude from the original conversation. An unknown result must not be resubmitted.",
    inputSchema:{requestId,waitSec},
    annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}
  },async(args,extra)=>response(await assistant.read(args,extra)));
  return assistant;
}
