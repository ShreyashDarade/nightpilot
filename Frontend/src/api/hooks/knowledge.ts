import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { CreateDraft, KnowledgeDoc, KnowledgeDocFull, KnowledgeKind } from '@/lib/domain/knowledge-docs';
import { http, isUnavailable } from '../client';

/** Knowledge documents (permission knowledge:manage, administrators). The list pages with meta.next_cursor. */
const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404].includes((err as { status?: number }).status ?? 0) && n < 1;

const PAGE = 50;
export const qkKnowledge = {
  all: ['knowledge-docs'] as const,
  list: (kind: KnowledgeKind | '') => ['knowledge-docs', 'list', kind] as const,
  doc: (id: string) => ['knowledge-docs', 'doc', id] as const,
};

/** Newest first, tenant documents and shared (scope "global") ones together. */
export const useKnowledgeDocs = (kind: KnowledgeKind | '', enabled = true) =>
  useInfiniteQuery({
    queryKey: qkKnowledge.list(kind),
    queryFn: async ({ pageParam }) => {
      const env = await http.get<KnowledgeDoc[]>('/v1/knowledge-docs', { kind: kind || undefined, limit: PAGE, cursor: pageParam ?? undefined });
      return { rows: env.data, next: env.meta.next_cursor ?? null };
    },
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next,
    enabled,
    retry,
  });

/** One document with its full text (fetched when the viewer opens). */
export const useKnowledgeDoc = (id: string | null) =>
  useQuery({ queryKey: qkKnowledge.doc(id ?? ''), queryFn: () => unwrap(http.get<KnowledgeDocFull>(`/v1/knowledge-docs/${id}`)), enabled: !!id, retry, staleTime: 30_000 });

export function useKnowledgeMutations() {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: qkKnowledge.all });
  return {
    /** 201 with the summary (the text is not echoed). A duplicate text is a 409 that names the existing id. */
    create: useMutation({
      mutationFn: ({ draft, metadata, key }: { draft: CreateDraft; metadata: Record<string, unknown>; key?: string }) =>
        unwrap(http.post<KnowledgeDoc>('/v1/knowledge-docs', { title: draft.title.trim(), text: draft.text, kind: draft.kind, metadata }, { idempotencyKey: key })),
      onSuccess: refresh,
    }),
    /** 204; the tenant's own documents only. */
    remove: useMutation({ mutationFn: (id: string) => http.delete(`/v1/knowledge-docs/${id}`).then(() => undefined), onSuccess: (_d, id) => {
      qc.removeQueries({ queryKey: qkKnowledge.doc(id) });
      refresh();
    } }),
  };
}
