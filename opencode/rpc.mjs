import { Rpc } from "@opencode/plugin/rpc";
import { TASK_TREE_RPC_DEFINITION } from "./task-rpc-contract.ts";

export const HarnessTasks = Rpc.define(TASK_TREE_RPC_DEFINITION);
export default HarnessTasks;
