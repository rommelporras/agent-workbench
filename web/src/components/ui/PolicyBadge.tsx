import { Badge } from "./badge";

export function ScopeBadge({ scope }: { scope: string }) {
  return <Badge variant="outline" className={scope === "work" ? "policy-work" : "policy-personal"}>{scope}</Badge>;
}

export function ClassificationBadge({ classification }: { classification: string }) {
  return <Badge variant="outline" data-classification={classification}>{classification}</Badge>;
}
