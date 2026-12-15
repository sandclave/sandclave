// af-prelude-version: 2
export interface ReplyFormat {
  prefix: string;
}

export function formatReply(fmt: ReplyFormat, text: string): string {
  return `${fmt.prefix}${text}`;
}
