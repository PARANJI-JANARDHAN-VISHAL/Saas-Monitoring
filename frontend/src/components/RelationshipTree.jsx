import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  FileText,
  GitBranch,
  ShieldAlert,
  User,
} from 'lucide-react';
import { Badge, EmptyState, LoadingState, btnSecondary, formatDateTime } from './ui';

const TIER_STYLES = {
  HIGH_RISK: { fill: '#991b1b', stroke: '#ef4444', text: '#fef2f2', badge: 'red' },
  SENSITIVE: { fill: '#92400e', stroke: '#f59e0b', text: '#fffbeb', badge: 'amber' },
  SAFE: { fill: '#065f46', stroke: '#10b981', text: '#ecfdf5', badge: 'green' },
};

const BRANCH_STYLES = {
  owners: { fill: '#7f1d1d', stroke: '#ef4444', text: '#fecaca' },
  editors: { fill: '#064e3b', stroke: '#10b981', text: '#a7f3d0' },
  downloaders: { fill: '#78350f', stroke: '#f59e0b', text: '#fde68a' },
  viewers: { fill: '#1e3a8a', stroke: '#3b82f6', text: '#bfdbfe' },
  external: { fill: '#701a75', stroke: '#e879f9', text: '#f5d0fe' },
  high_risk: { fill: '#7f1d1d', stroke: '#ef4444', text: '#fecaca' },
  sensitive: { fill: '#78350f', stroke: '#f59e0b', text: '#fde68a' },
  safe: { fill: '#064e3b', stroke: '#10b981', text: '#a7f3d0' },
};

function truncate(str, max = 26) {
  const s = String(str || '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function buildFileToUserTree(data) {
  if (!data) return null;

  const owners = [];
  const editors = [];
  const downloaders = [];
  const viewers = [];
  const external = [];

  const seenByGroup = {
    owners: new Set(),
    editors: new Set(),
    downloaders: new Set(),
    viewers: new Set(),
    external: new Set(),
  };

  const pushUnique = (group, arr, node) => {
    const key = String(node.id || node.label);
    if (!key || seenByGroup[group].has(key)) return;
    seenByGroup[group].add(key);
    arr.push(node);
  };

  const ownerLabel = data.owned_by?.email || data.owner_email || data.created_by;
  if (ownerLabel) {
    pushUnique('owners', owners, {
      id: `owner:${ownerLabel}`,
      userId: null,
      label: ownerLabel,
      subtitle: 'File Owner',
      type: 'user',
      external: false,
      meta: { role: 'Owner', source: 'file_metadata' },
    });
  }

  const users = Array.isArray(data.users) ? data.users : [];
  for (const u of users) {
    const actions = u.actions || {};
    const actionKeys = Object.keys(actions).map((k) => k.toUpperCase());
    const label = u.email || u.display_name || u.user_id;
    const baseNode = {
      id: `user:${u.user_id}`,
      userId: u.user_id,
      label,
      subtitle: `${u.total_interactions || 0} event${u.total_interactions === 1 ? '' : 's'}`,
      type: 'user',
      external: false,
      meta: u,
    };

    if (u.is_owner) {
      pushUnique('owners', owners, { ...baseNode, id: `owner:${u.user_id}` });
    }
    if (actionKeys.some((a) => a.includes('MODIFY') || a.includes('EDIT') || a.includes('UPLOAD') || a.includes('DELETE'))) {
      pushUnique('editors', editors, { ...baseNode, id: `editor:${u.user_id}` });
    }
    if (actionKeys.some((a) => a.includes('DOWNLOAD') || a.includes('SHARE') || a.includes('PERMISSION'))) {
      pushUnique('downloaders', downloaders, { ...baseNode, id: `downloader:${u.user_id}` });
    }
    if (
      actionKeys.some((a) => a.includes('ACCESS') || a.includes('VIEW') || a.includes('READ')) ||
      (!u.is_owner && actionKeys.length === 0)
    ) {
      pushUnique('viewers', viewers, { ...baseNode, id: `viewer:${u.user_id}` });
    }
  }

  for (const c of data.collaborators || []) {
    const principal = c.principal;
    if (!principal) continue;
    const roles = (c.roles || []).map((r) => String(r).toLowerCase());
    const node = {
      id: `collab:${principal}`,
      userId: null,
      label: principal,
      subtitle: c.external ? 'External collaborator' : roles.join(', ') || 'Collaborator',
      type: 'collaborator',
      external: Boolean(c.external),
      meta: c,
    };
    if (c.external) {
      pushUnique('external', external, node);
    } else if (roles.some((r) => r.includes('owner'))) {
      pushUnique('owners', owners, node);
    } else if (roles.some((r) => r.includes('write') || r.includes('edit'))) {
      pushUnique('editors', editors, node);
    } else {
      pushUnique('viewers', viewers, node);
    }
  }

  for (const ext of data.external_recipients || []) {
    pushUnique('external', external, {
      id: `ext:${ext}`,
      userId: null,
      label: ext,
      subtitle: 'External exposure',
      type: 'external',
      external: true,
      meta: { principal: ext, external: true },
    });
  }

  const branches = [
    { id: 'owners', label: 'Owners', styleKey: 'owners', children: owners },
    { id: 'editors', label: 'Editors / Modifiers', styleKey: 'editors', children: editors },
    { id: 'downloaders', label: 'Download / Share', styleKey: 'downloaders', children: downloaders },
    { id: 'viewers', label: 'Viewers / Access', styleKey: 'viewers', children: viewers },
    { id: 'external', label: 'External Exposure', styleKey: 'external', children: external },
  ].filter((b) => b.children.length > 0);

  return {
    mode: 'file-to-user',
    root: {
      id: data.file_id,
      label: data.name || data.file_id,
      subtitle: `${data.sensitivity_tier || 'SAFE'} (${data.sensitivity_score ?? 0}/100) · ${data.sharing_scope || 'private'}`,
      tier: data.sensitivity_tier || 'SAFE',
      meta: data,
    },
    branches,
  };
}

function buildUserToFileTree(data) {
  if (!data) return null;

  const highRisk = [];
  const sensitive = [];
  const safe = [];

  for (const f of data.files || []) {
    const score = Number(f.sensitivity_score ?? 0);
    const tier = f.sensitivity_tier || (score >= 60 ? 'HIGH_RISK' : score >= 20 ? 'SENSITIVE' : 'SAFE');
    const topAction = Object.keys(f.actions || {})[0] || 'ACCESS';
    const node = {
      id: `file:${f.file_id}`,
      fileId: f.file_id,
      label: f.name || f.file_id,
      subtitle: `S=${score}/100 · ${topAction} (${f.total_interactions || 0}x)`,
      type: 'file',
      tier,
      meta: f,
    };
    if (tier === 'HIGH_RISK' || score >= 60) {
      highRisk.push(node);
    } else if (tier === 'SENSITIVE' || score >= 20) {
      sensitive.push(node);
    } else {
      safe.push(node);
    }
  }

  const branches = [
    { id: 'high_risk', label: 'High-Risk Files (S ≥ 60)', styleKey: 'high_risk', children: highRisk },
    { id: 'sensitive', label: 'Sensitive Files (20–59)', styleKey: 'sensitive', children: sensitive },
    { id: 'safe', label: 'Safe Files (S < 20)', styleKey: 'safe', children: safe },
  ].filter((b) => b.children.length > 0);

  return {
    mode: 'user-to-file',
    root: {
      id: data.user_id,
      label: data.email || data.display_name || data.user_id,
      subtitle: `${data.business_role || 'GENERAL'} · ${data.total_files_accessed ?? 0} file${data.total_files_accessed === 1 ? '' : 's'} · ${data.total_interactions ?? 0} events`,
      tier: 'SAFE',
      meta: data,
    },
    branches,
  };
}

function computeLayout(tree) {
  const leafGap = 54;
  const branchGap = 24;
  const padY = 32;
  const rootX = 24;
  const branchX = 290;
  const leafX = 540;
  const rootW = 210;
  const branchW = 190;
  const leafW = 240;
  const nodeH = 42;

  const branchNodes = [];
  const leafNodes = [];
  let cursorY = padY;

  for (const branch of tree.branches) {
    const startY = cursorY;
    for (const child of branch.children) {
      leafNodes.push({
        ...child,
        branchId: branch.id,
        styleKey: branch.styleKey,
        x: leafX,
        y: cursorY,
        w: leafW,
        h: nodeH,
      });
      cursorY += leafGap;
    }
    const endY = cursorY - leafGap;
    const midY = (startY + endY) / 2;
    branchNodes.push({
      ...branch,
      x: branchX,
      y: midY,
      w: branchW,
      h: nodeH,
    });
    cursorY += branchGap;
  }

  const totalHeight = Math.max(220, cursorY + padY - branchGap);
  const rootY = totalHeight / 2 - nodeH / 2;

  return {
    width: 810,
    height: totalHeight,
    root: { ...tree.root, x: rootX, y: rootY, w: rootW, h: nodeH },
    branches: branchNodes,
    leaves: leafNodes,
  };
}

function bezierPath(x1, y1, x2, y2) {
  const cx = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
}

export default function RelationshipTree({
  mode = 'file-to-user',
  data,
  loading = false,
  error = '',
  onSelectUser,
  onSelectFile,
}) {
  const [selectedLeaf, setSelectedLeaf] = useState(null);

  const tree = useMemo(() => {
    if (!data) return null;
    return mode === 'user-to-file' ? buildUserToFileTree(data) : buildFileToUserTree(data);
  }, [data, mode]);

  const layout = useMemo(() => {
    if (!tree || tree.branches.length === 0) return null;
    return computeLayout(tree);
  }, [tree]);

  if (loading) {
    return <LoadingState label="Building interactive relationship tree…" />;
  }

  if (error) {
    return (
      <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-400 flex items-center gap-2">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        <span>{error}</span>
      </div>
    );
  }

  if (!data || !tree) {
    return (
      <EmptyState
        icon={GitBranch}
        title={mode === 'user-to-file' ? 'Select a user to inspect' : 'Select a file to inspect'}
        message={
          mode === 'user-to-file'
            ? 'Choose a user from the selector above to render their interactive User-to-File relationship tree (IEEE Figure 4).'
            : 'Choose a cloud file from the selector above to render its interactive File-to-User relationship tree (IEEE Figure 3).'
        }
      />
    );
  }

  if (!layout) {
    return (
      <EmptyState
        icon={GitBranch}
        title="No mapped interactions yet"
        message={
          mode === 'user-to-file'
            ? 'This user has no recorded cloud file access events yet. Real downloads, edits, and proxy accesses appear here automatically.'
            : 'This file has no recorded user interactions or collaborators yet. Real downloads, shares, and proxy accesses appear here automatically.'
        }
      />
    );
  }

  const rootStyle =
    mode === 'file-to-user'
      ? TIER_STYLES[layout.root.tier] || TIER_STYLES.SAFE
      : { fill: '#1e293b', stroke: '#38bdf8', text: '#f8fafc' };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
        <div className="flex items-center gap-2">
          <GitBranch className="h-4 w-4 text-blue-500" />
          <span className="font-semibold text-slate-800 dark:text-slate-200">
            {mode === 'file-to-user'
              ? 'Figure 3 — File-to-User Relationship Tree'
              : 'Figure 4 — User-to-File Relationship Tree'}
          </span>
        </div>
        <span>Click any leaf node to inspect details or pivot tree direction</span>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-950 p-3">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="w-full min-w-[720px] h-auto select-none"
          role="img"
          aria-label={
            mode === 'file-to-user'
              ? `File to user relationship tree for ${layout.root.label}`
              : `User to file relationship tree for ${layout.root.label}`
          }
        >
          {/* Root -> Branch edges */}
          {layout.branches.map((branch) => {
            const bStyle = BRANCH_STYLES[branch.styleKey] || BRANCH_STYLES.viewers;
            return (
              <path
                key={`edge-root-${branch.id}`}
                d={bezierPath(
                  layout.root.x + layout.root.w,
                  layout.root.y + layout.root.h / 2,
                  branch.x,
                  branch.y + branch.h / 2
                )}
                fill="none"
                stroke={bStyle.stroke}
                strokeOpacity="0.65"
                strokeWidth="2"
              />
            );
          })}

          {/* Branch -> Leaf edges */}
          {layout.leaves.map((leaf) => {
            const parentBranch = layout.branches.find((b) => b.id === leaf.branchId);
            if (!parentBranch) return null;
            const bStyle = BRANCH_STYLES[leaf.styleKey] || BRANCH_STYLES.viewers;
            const isSelected = selectedLeaf?.id === leaf.id;
            return (
              <path
                key={`edge-${parentBranch.id}-${leaf.id}`}
                d={bezierPath(
                  parentBranch.x + parentBranch.w,
                  parentBranch.y + parentBranch.h / 2,
                  leaf.x,
                  leaf.y + leaf.h / 2
                )}
                fill="none"
                stroke={isSelected ? '#38bdf8' : bStyle.stroke}
                strokeOpacity={isSelected ? '1' : '0.55'}
                strokeWidth={isSelected ? '2.5' : '1.75'}
              />
            );
          })}

          {/* Root node */}
          <g transform={`translate(${layout.root.x}, ${layout.root.y})`}>
            <rect
              width={layout.root.w}
              height={layout.root.h}
              rx="8"
              fill={rootStyle.fill}
              stroke={rootStyle.stroke}
              strokeWidth="2"
            />
            <text x="12" y="18" fill={rootStyle.text} fontSize="11.5" fontWeight="700">
              {truncate(layout.root.label, 24)}
            </text>
            <text x="12" y="33" fill={rootStyle.text} fillOpacity="0.82" fontSize="9.5">
              {truncate(layout.root.subtitle, 30)}
            </text>
          </g>

          {/* Branch category nodes */}
          {layout.branches.map((branch) => {
            const bStyle = BRANCH_STYLES[branch.styleKey] || BRANCH_STYLES.viewers;
            return (
              <g key={`branch-${branch.id}`} transform={`translate(${branch.x}, ${branch.y})`}>
                <rect
                  width={branch.w}
                  height={branch.h}
                  rx="8"
                  fill={bStyle.fill}
                  stroke={bStyle.stroke}
                  strokeWidth="1.5"
                />
                <text x="12" y="18" fill={bStyle.text} fontSize="11" fontWeight="700">
                  {truncate(branch.label, 22)}
                </text>
                <text x="12" y="33" fill={bStyle.text} fillOpacity="0.8" fontSize="9.5">
                  {branch.children.length} {mode === 'file-to-user' ? 'account' : 'file'}
                  {branch.children.length === 1 ? '' : 's'}
                </text>
              </g>
            );
          })}

          {/* Interactive Leaf nodes */}
          {layout.leaves.map((leaf) => {
            const bStyle = BRANCH_STYLES[leaf.styleKey] || BRANCH_STYLES.viewers;
            const isSelected = selectedLeaf?.id === leaf.id;
            return (
              <g
                key={`leaf-${leaf.id}`}
                transform={`translate(${leaf.x}, ${leaf.y})`}
                onClick={() => setSelectedLeaf(leaf)}
                style={{ cursor: 'pointer' }}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedLeaf(leaf);
                  }
                }}
              >
                <rect
                  width={leaf.w}
                  height={leaf.h}
                  rx="8"
                  fill={isSelected ? '#0f172a' : '#111827'}
                  stroke={isSelected ? '#38bdf8' : bStyle.stroke}
                  strokeWidth={isSelected ? '2.25' : '1.25'}
                />
                <text x="12" y="18" fill="#f8fafc" fontSize="11" fontWeight="600">
                  {truncate(leaf.label, 28)}
                </text>
                <text x="12" y="33" fill="#94a3b8" fontSize="9.5">
                  {truncate(leaf.subtitle, 34)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Selected Node Inspector */}
      {selectedLeaf && (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 p-3 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2">
              {selectedLeaf.type === 'file' ? (
                <FileText className="h-4 w-4 text-blue-500 shrink-0" />
              ) : selectedLeaf.external ? (
                <ShieldAlert className="h-4 w-4 text-fuchsia-400 shrink-0" />
              ) : (
                <User className="h-4 w-4 text-emerald-500 shrink-0" />
              )}
              <span className="text-xs font-bold text-slate-900 dark:text-white truncate">
                {selectedLeaf.label}
              </span>
              {selectedLeaf.external && <Badge tone="red">External</Badge>}
              {selectedLeaf.tier && (
                <Badge tone={(TIER_STYLES[selectedLeaf.tier] || TIER_STYLES.SAFE).badge}>
                  {selectedLeaf.tier}
                </Badge>
              )}
            </div>
            <p className="text-[11px] text-slate-600 dark:text-slate-400">
              {selectedLeaf.subtitle}
              {selectedLeaf.meta?.last_activity
                ? ` · Last activity: ${formatDateTime(selectedLeaf.meta.last_activity)}`
                : ''}
            </p>
            {selectedLeaf.meta?.actions && Object.keys(selectedLeaf.meta.actions).length > 0 && (
              <div className="flex flex-wrap gap-1 pt-0.5">
                {Object.entries(selectedLeaf.meta.actions).map(([act, count]) => (
                  <span
                    key={act}
                    className="rounded bg-slate-200 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:text-slate-300"
                  >
                    {act}: {count}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="flex items-center gap-2">
            {mode === 'file-to-user' && selectedLeaf.userId && onSelectUser && (
              <button
                type="button"
                className={btnSecondary}
                onClick={() => {
                  setSelectedLeaf(null);
                  onSelectUser(selectedLeaf.userId);
                }}
              >
                <ArrowRightLeft className="h-3.5 w-3.5" />
                Open User-to-File Tree
              </button>
            )}
            {mode === 'user-to-file' && selectedLeaf.fileId && onSelectFile && (
              <button
                type="button"
                className={btnSecondary}
                onClick={() => {
                  setSelectedLeaf(null);
                  onSelectFile(selectedLeaf.fileId);
                }}
              >
                <ArrowRightLeft className="h-3.5 w-3.5" />
                Open File-to-User Tree
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
