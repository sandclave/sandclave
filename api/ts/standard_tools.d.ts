// Include alongside af.d.ts only for loops importing the embedded standard_tools package.
import type { StandardToolName, StandardToolDefinition, StandardToolOptions } from "./af";

type Head<K extends string> = K extends `${infer H}.${string}` ? H : K;
type Children<K extends string, H extends string> = K extends `${H}.${infer T}` ? T : never;
type Tree<Names extends string> = {
  [K in Head<Names>]: K extends Names
    ? (options?: Omit<StandardToolOptions, "only" | "exclude">) => StandardToolDefinition
    : Tree<Children<Names, K>>;
};

declare global {
  const standardTools: Pick<typeof tool, "use" | "builtin"> & Tree<StandardToolName>;
}
