"use client";

import * as React from "react";

import { ArrowDownIcon, ArrowUpIcon, ChevronRightIcon, PencilIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type { Finding, FindingCase, FindingCaseWithMembers, FindingChainSuggestion } from "@/lib/types";
import { cn } from "@/lib/utils";

function findingLabel(f: Finding): string {
  if (f.name?.trim()) return f.name;
  if (f.vulnclass?.trim()) return f.vulnclass;
  return t("Uncategorized");
}

// Only confirmed or verified findings can be chained (same gate as the
// backend: ChainEligibleFinding); false positives never qualify.
function chainEligible(f: Finding): boolean {
  if (!f.finding_id) return false;
  if (f.status === "false_positive" || f.verification_status === "false_positive") return false;
  return f.status === "confirmed" || f.verification_status === "verified";
}

function basisLabel(basis: FindingChainSuggestion["basis"]): string {
  switch (basis) {
    case "shared_intent":
      return t("Shared intent");
    case "shared_asset":
      return t("Shared asset");
    case "shared_intent_and_asset":
      return t("Shared intent and asset");
  }
}

export function FindingChainsSection({ taskId, findings }: { taskId: string; findings: Finding[] }) {
  const [cases, setCases] = React.useState<FindingCase[]>([]);
  const [expandedId, setExpandedId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<FindingCaseWithMembers | null>(null);
  const [suggestions, setSuggestions] = React.useState<FindingChainSuggestion[]>([]);
  const [newTitle, setNewTitle] = React.useState("");
  const [newDescription, setNewDescription] = React.useState("");
  const [addFindingId, setAddFindingId] = React.useState("");
  const [addLinkNote, setAddLinkNote] = React.useState("");
  const [editingNote, setEditingNote] = React.useState<{ findingId: number; text: string } | null>(null);
  const [busy, setBusy] = React.useState<string | null>(null);

  const byFindingId = React.useMemo(() => {
    const map = new Map<string, Finding>();
    for (const f of findings) {
      if (f.finding_id) map.set(f.finding_id, f);
    }
    return map;
  }, [findings]);
  const eligible = React.useMemo(() => findings.filter(chainEligible), [findings]);

  const loadCases = React.useCallback(async () => {
    try {
      setCases(await api.findingCases(taskId));
    } catch {
      // Keep the last snapshot on transient failures; mutations surface errors.
    }
  }, [taskId]);

  const loadDetail = React.useCallback(
    async (caseId: number) => {
      try {
        const loaded = await api.getFindingCase(taskId, caseId);
        // The demo backend returns {} for an unknown case: coerce so the
        // member list below never spreads undefined.
        setDetail({ ...loaded, members: loaded.members ?? [] });
      } catch {
        // Keep the last snapshot on transient failures.
      }
    },
    [taskId],
  );

  const loadSuggestions = React.useCallback(async () => {
    try {
      setSuggestions(await api.findingCaseSuggestions(taskId));
    } catch {
      // Suggestions are advisory; a failed load hides the section.
      setSuggestions([]);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadCases();
    void loadSuggestions();
  }, [loadCases, loadSuggestions]);

  React.useEffect(() => {
    if (expandedId === null) {
      setDetail(null);
      return;
    }
    void loadDetail(expandedId);
  }, [expandedId, loadDetail]);

  // A 409 means another writer bumped the case version: reload so the
  // operator retries against the current version instead of a stale one.
  const handleConflict = React.useCallback(
    async (e: unknown) => {
      if (e instanceof ApiError && e.status === 409) {
        toast.error(t("Chain changed by another writer — reloaded to the latest version"));
        await loadCases();
        if (expandedId !== null) await loadDetail(expandedId);
        return true;
      }
      return false;
    },
    [expandedId, loadCases, loadDetail],
  );

  const toggle = (caseId: number) => setExpandedId((cur) => (cur === caseId ? null : caseId));

  const createCase = async () => {
    const title = newTitle.trim();
    if (!title) {
      toast.error(t("Chain title is required"));
      return;
    }
    setBusy("create");
    try {
      const c = await api.createFindingCase(taskId, title, newDescription.trim());
      setNewTitle("");
      setNewDescription("");
      toast.success(t("Chain created"));
      await loadCases();
      setExpandedId(c.id);
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const createFromSuggestion = async (sug: FindingChainSuggestion) => {
    const title = sug.members.map((m) => m.title).join(" → ");
    setBusy(`sug-${sug.members.map((m) => m.finding_id).join("-")}`);
    try {
      const c = await api.createFindingCase(taskId, title, sug.reasons.join("; "));
      let version = c.version;
      for (const m of sug.members) {
        const res = await api.addFindingCaseMember(taskId, c.id, m.finding_id, "", version);
        version = res.version;
      }
      toast.success(t("Chain created"));
      await loadCases();
      await loadSuggestions();
      setExpandedId(c.id);
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const addMember = async () => {
    if (!detail) return;
    const findingId = Number.parseInt(addFindingId, 10);
    if (!findingId) {
      toast.error(t("Select a finding to add"));
      return;
    }
    setBusy("add");
    try {
      await api.addFindingCaseMember(taskId, detail.id, findingId, addLinkNote.trim(), detail.version);
      setAddFindingId("");
      setAddLinkNote("");
      toast.success(t("Finding added to chain"));
      await loadDetail(detail.id);
      await loadCases();
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const moveMember = async (findingId: number, direction: -1 | 1) => {
    if (!detail) return;
    const sorted = [...detail.members].sort((a, b) => a.position - b.position);
    const idx = sorted.findIndex((m) => m.finding_id === findingId);
    const neighbour = sorted[idx + direction];
    if (idx < 0 || !neighbour) return;
    setBusy(`move-${findingId}`);
    try {
      await api.updateFindingCaseMember(taskId, detail.id, findingId, { position: neighbour.position }, detail.version);
      await loadDetail(detail.id);
      await loadCases();
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const saveNote = async (findingId: number) => {
    if (!detail || !editingNote) return;
    setBusy(`note-${findingId}`);
    try {
      await api.updateFindingCaseMember(
        taskId,
        detail.id,
        findingId,
        { link_note: editingNote.text.trim() },
        detail.version,
      );
      setEditingNote(null);
      toast.success(t("Note saved"));
      await loadDetail(detail.id);
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const removeMember = async (findingId: number) => {
    if (!detail) return;
    setBusy(`remove-${findingId}`);
    try {
      await api.removeFindingCaseMember(taskId, detail.id, findingId, detail.version);
      toast.success(t("Finding removed from chain"));
      await loadDetail(detail.id);
      await loadCases();
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const deleteCase = async (caseId: number) => {
    setBusy(`delete-${caseId}`);
    try {
      await api.deleteFindingCase(taskId, caseId);
      if (expandedId === caseId) setExpandedId(null);
      toast.success(t("Chain deleted"));
      await loadCases();
      await loadSuggestions();
    } catch (e) {
      if (!(await handleConflict(e))) toast.error(t("Update failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const memberFinding = (findingId: number) => byFindingId.get(String(findingId));
  const inCase = new Set(detail?.members.map((m) => String(m.finding_id)) ?? []);
  const addable = eligible.filter((f) => f.finding_id && !inCase.has(f.finding_id));
  const sortedMembers = detail ? [...detail.members].sort((a, b) => a.position - b.position) : [];

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-4 py-4">
        <div className="mb-3 flex items-center gap-2">
          <span className="text-sm font-medium">{t("Attack chains")}</span>
          <Badge variant="outline">{t("{count} chains", { count: cases.length })}</Badge>
          <span className="ml-auto hidden text-xs text-muted-foreground sm:block">
            {t("Only confirmed or verified findings can be added to a chain.")}
          </span>
        </div>

        <div className="mb-4 flex flex-col gap-2 sm:flex-row">
          <Input
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            placeholder={t("Chain title")}
            aria-label={t("Chain title")}
          />
          <Input
            value={newDescription}
            onChange={(e) => setNewDescription(e.target.value)}
            placeholder={t("Description (optional)")}
            aria-label={t("Description (optional)")}
          />
          <Button onClick={createCase} disabled={busy === "create"} className="shrink-0">
            {t("New chain")}
          </Button>
        </div>

        {suggestions.length > 0 && (
          <div className="mb-4 rounded-md border bg-muted/30 px-3 py-2">
            <div className="mb-2 text-xs font-medium text-muted-foreground">{t("Suggested chains")}</div>
            {suggestions.map((sug, i) => (
              <div key={i} className="mb-2 border-b pb-2 last:mb-0 last:border-b-0 last:pb-0">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <Badge variant="outline">{basisLabel(sug.basis)}</Badge>
                  <Badge variant="outline">
                    {t("Confidence {confidence}%", { confidence: Math.round(sug.confidence * 100) })}
                  </Badge>
                  <span className="min-w-0 flex-1 truncate">{sug.members.map((m) => m.title).join(" → ")}</span>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy?.startsWith("sug-") ?? false}
                    onClick={() => void createFromSuggestion(sug)}
                  >
                    {t("Use suggestion")}
                  </Button>
                </div>
                <ul className="mt-1 list-disc pl-5 text-xs text-muted-foreground">
                  {sug.reasons.map((reason, j) => (
                    <li key={j}>{reason}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}

        {cases.length === 0 && (
          <p className="py-4 text-center text-sm text-muted-foreground">{t("No chains yet for this task.")}</p>
        )}
        {cases.map((c) => (
          <div key={c.id} className="border-b last:border-b-0">
            <div className="flex w-full items-center gap-2 py-2 text-sm">
              <button
                type="button"
                onClick={() => toggle(c.id)}
                className="flex min-w-0 flex-1 items-center gap-2 text-left"
              >
                <ChevronRightIcon
                  className={cn(
                    "size-4 shrink-0 text-muted-foreground transition-transform",
                    expandedId === c.id && "rotate-90",
                  )}
                />
                <span className="truncate font-medium">{c.title}</span>
                {c.id === detail?.id && (
                  <Badge variant="outline">{t("{count} steps", { count: detail.members.length })}</Badge>
                )}
                <Badge variant="outline">
                  {t("Version {version}", { version: c.id === detail?.id ? detail.version : c.version })}
                </Badge>
              </button>
              <Button
                size="sm"
                variant="ghost"
                disabled={busy === `delete-${c.id}`}
                onClick={() => void deleteCase(c.id)}
                aria-label={t("Delete chain")}
              >
                <Trash2Icon className="size-4" />
              </Button>
            </div>
            {expandedId === c.id && detail?.id === c.id && (
              <div className="bg-muted/30 px-3 pb-3 pl-9">
                {c.description && <p className="mb-2 text-xs text-muted-foreground">{c.description}</p>}
                <div className="mb-1 text-xs font-medium text-muted-foreground">{t("Steps")}</div>
                {sortedMembers.length === 0 && (
                  <p className="py-2 text-xs text-muted-foreground">{t("No steps yet — add a finding below.")}</p>
                )}
                {sortedMembers.map((m, idx) => {
                  const f = memberFinding(m.finding_id);
                  const isEditing = editingNote?.findingId === m.finding_id;
                  return (
                    <div key={m.finding_id} className="flex items-start gap-2 border-b py-2 text-sm last:border-b-0">
                      <span className="mt-0.5 w-5 shrink-0 text-xs text-muted-foreground">{m.position}.</span>
                      {f && <StatusBadge domain="severity" value={f.severity} dot />}
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium">{f ? findingLabel(f) : `#${m.finding_id}`}</div>
                        {isEditing ? (
                          <div className="mt-1 flex gap-2">
                            <Input
                              value={editingNote.text}
                              onChange={(e) => setEditingNote({ findingId: m.finding_id, text: e.target.value })}
                              placeholder={t("Link note (optional)")}
                              aria-label={t("Link note (optional)")}
                            />
                            <Button
                              size="sm"
                              disabled={busy === `note-${m.finding_id}`}
                              onClick={() => void saveNote(m.finding_id)}
                            >
                              {t("Save note")}
                            </Button>
                            <Button size="sm" variant="ghost" onClick={() => setEditingNote(null)}>
                              <XIcon className="size-4" />
                            </Button>
                          </div>
                        ) : (
                          m.link_note && (
                            <div className="mt-0.5 text-xs text-muted-foreground italic">{m.link_note}</div>
                          )
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          disabled={idx === 0 || busy === `move-${m.finding_id}`}
                          onClick={() => void moveMember(m.finding_id, -1)}
                          aria-label={t("Move up")}
                          title={t("Move up")}
                        >
                          <ArrowUpIcon className="size-4" />
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          disabled={idx === sortedMembers.length - 1 || busy === `move-${m.finding_id}`}
                          onClick={() => void moveMember(m.finding_id, 1)}
                          aria-label={t("Move down")}
                          title={t("Move down")}
                        >
                          <ArrowDownIcon className="size-4" />
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          onClick={() => setEditingNote({ findingId: m.finding_id, text: m.link_note })}
                          aria-label={t("Edit note")}
                          title={t("Edit note")}
                        >
                          <PencilIcon className="size-4" />
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          disabled={busy === `remove-${m.finding_id}`}
                          onClick={() => void removeMember(m.finding_id)}
                          aria-label={t("Remove from chain")}
                          title={t("Remove from chain")}
                        >
                          <XIcon className="size-4" />
                        </Button>
                      </div>
                    </div>
                  );
                })}
                <div className="mt-2 flex flex-col gap-2 sm:flex-row">
                  <Select value={addFindingId} onValueChange={setAddFindingId}>
                    <SelectTrigger className="min-w-0 flex-1">
                      <SelectValue placeholder={t("Select a finding")} />
                    </SelectTrigger>
                    <SelectContent position="popper">
                      <SelectGroup>
                        {addable.map((f) => (
                          <SelectItem key={f.finding_id} value={f.finding_id as string}>
                            {findingLabel(f)}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                  <Input
                    value={addLinkNote}
                    onChange={(e) => setAddLinkNote(e.target.value)}
                    placeholder={t("Link note (optional)")}
                    aria-label={t("Link note (optional)")}
                    className="min-w-0 flex-1"
                  />
                  <Button size="sm" disabled={busy === "add"} onClick={() => void addMember()} className="shrink-0">
                    {t("Add to chain")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
