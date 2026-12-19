/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Per tool, at one level: on or off, and when on, allowed or asked about
 * each time; what applies across the layers and who decided it. A word a
 * stricter level said is shown locked. Controlled: the page reads the layers
 * and saves each change (`editedRules`) itself.
 */

import type { JSX, ReactNode } from 'react';
import { Button, Text, ToggleSwitch } from '@primer/react';
import { Box } from '@datalayer/primer-addons';
import {
  INHERIT,
  TOOL_DECISION_COLORS,
  TOOL_DECISION_WORDS,
  decidedAbove,
  layerWords,
  toolTitle,
  type ToolDecision,
  type ToolDecisionChoice,
  type ToolEntry,
  type ToolInfo,
  type ToolLevel,
  type ToolVerdict
} from '../tools.js';
import { ChoiceSwitch, LockedBy } from './parts.js';

const MODE_OPTIONS = (['allow', 'ask'] as const).map(value => ({
  value,
  label: TOOL_DECISION_WORDS[value].label,
  says: TOOL_DECISION_WORDS[value].says,
  color: TOOL_DECISION_COLORS[value]
}));

/** Where a row's switches stand: on or off, and when on, allow or ask. */
export function rowState(
  own: ToolDecisionChoice,
  verdict: Pick<ToolVerdict, 'decision' | 'layer'>,
  level: ToolLevel
): { on: boolean; mode: ToolDecision | null; locked: boolean } {
  const effective = verdict.decision;
  const locked = decidedAbove(verdict, level);
  // The switch shows this level's own word; where it says nothing, what applies.
  const on = own === 'deny' ? false : own === INHERIT || locked ? effective !== 'deny' : true;
  const mode: ToolDecision | null = own === 'allow' || own === 'ask' ? own : effective === 'deny' ? null : effective;
  return { on, mode, locked };
}

export interface ToolDecisionRowProps {
  tool: ToolInfo;
  /** The level this row changes. */
  level: ToolLevel;
  /** The level's own word on the tool, or `inherit`. */
  own: ToolDecisionChoice;
  /** What applies across the layers, and who decided it. */
  verdict: Pick<ToolVerdict, 'decision' | 'layer'> & { detail?: string };
  onDecide: (choice: ToolDecisionChoice) => void;
  /** Shows what applies, nothing to press. */
  readOnly?: boolean;
  /** A change of this tool is being saved. */
  busy?: boolean;
  /** More to say of the tool, under its name (chips). */
  badges?: ReactNode;
  /** More controls, before the switches. */
  actions?: ReactNode;
}

/** One tool: its switches and how it runs, decided by whom. */
export function ToolDecisionRow({
  tool,
  level,
  own,
  verdict,
  onDecide,
  readOnly = false,
  busy = false,
  badges,
  actions
}: ToolDecisionRowProps): JSX.Element {
  const effective = verdict.decision;
  const { on, mode, locked } = rowState(own, verdict, level);
  const labelId = `agent-shield-tool-${tool.name}`;
  return (
    <Box
      data-tool-decision={tool.name}
      data-decision={effective}
      sx={{
        display: 'grid',
        gridTemplateColumns: ['1fr', '1fr', 'minmax(0, 1fr) auto'],
        gap: 3,
        alignItems: 'center',
        px: 3,
        py: 2,
        position: 'relative',
        borderTop: '1px solid',
        borderColor: 'border.muted',
        opacity: effective === 'deny' ? 0.72 : 1,
        transition: 'background-color 120ms ease',
        '&:hover': { bg: 'canvas.subtle' },
        '&::before': {
          content: '""',
          position: 'absolute',
          left: 0,
          top: 0,
          bottom: 0,
          width: '3px',
          bg: TOOL_DECISION_COLORS[effective]
        }
      }}
    >
      <Box sx={{ minWidth: 0 }}>
        <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 2, flexWrap: 'wrap' }}>
          <Text id={labelId} sx={{ fontWeight: 'bold', fontSize: 1, textTransform: 'capitalize' }}>
            {toolTitle(tool)}
          </Text>
          <Text sx={{ fontFamily: 'mono', fontSize: 0, color: 'fg.subtle' }}>{tool.name}</Text>
        </Box>
        {tool.description ? (
          <Text
            as="p"
            title={tool.description}
            sx={{
              fontSize: 0,
              color: 'fg.muted',
              m: 0,
              mt: '2px',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
              maxWidth: '88ch'
            }}
          >
            {tool.description}
          </Text>
        ) : null}
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 1, alignItems: 'center' }}>
          {badges}
          <Text sx={{ fontSize: 0, color: 'fg.subtle' }} title={verdict.detail}>
            {TOOL_DECISION_WORDS[effective].label}, decided by {layerWords(verdict.layer)}
          </Text>
        </Box>
      </Box>
      <Box
        sx={{ display: 'flex', alignItems: 'center', gap: 3, justifyContent: ['flex-start', 'flex-start', 'flex-end'], flexWrap: 'wrap' }}
      >
        {actions}
        {locked ? <LockedBy who={layerWords(verdict.layer)} /> : null}
        {own !== INHERIT && !readOnly ? (
          <Button
            variant="invisible"
            size="small"
            disabled={busy}
            onClick={() => onDecide(INHERIT)}
            title="Clear this level’s word: the levels above decide again."
          >
            Clear
          </Button>
        ) : null}
        <ChoiceSwitch
          name={`How ${tool.name} runs`}
          options={MODE_OPTIONS}
          value={on ? mode : null}
          disabled={readOnly || locked || !on}
          busy={busy}
          onChange={next => onDecide(next)}
        />
        <ToggleSwitch
          size="small"
          aria-labelledby={labelId}
          checked={on}
          disabled={readOnly || locked || busy}
          onClick={() => onDecide(on ? 'deny' : own === 'deny' ? INHERIT : 'allow')}
          statusLabelPosition="end"
        />
      </Box>
    </Box>
  );
}

export interface ToolDecisionEditorProps {
  /** The level the editor changes. */
  level: ToolLevel;
  /** The tools, each with its own word and what applies (`toolEntries`). */
  tools: readonly ToolEntry[];
  onDecide: (tool: string, choice: ToolDecisionChoice) => void;
  readOnly?: boolean;
  /** The tool whose change is being saved. */
  busyTool?: string;
  /** Shown when there is no tool. */
  empty?: ReactNode;
}

/** The tools of one level, one row each, in a bordered list. */
export function ToolDecisionEditor({
  level,
  tools,
  onDecide,
  readOnly = false,
  busyTool,
  empty = 'No tool to decide.'
}: ToolDecisionEditorProps): JSX.Element {
  return (
    <Box
      data-tool-decisions={level}
      sx={{ border: '1px solid', borderColor: 'border.default', borderRadius: 2, overflow: 'hidden', bg: 'canvas.default' }}
    >
      {tools.length === 0 ? (
        <Box sx={{ p: 3, color: 'fg.muted', fontSize: 1 }}>{empty}</Box>
      ) : (
        tools.map(entry => (
          <ToolDecisionRow
            key={entry.tool.name}
            tool={entry.tool}
            level={level}
            own={entry.own}
            verdict={entry.verdict}
            readOnly={readOnly}
            busy={busyTool === entry.tool.name}
            onDecide={choice => onDecide(entry.tool.name, choice)}
          />
        ))
      )}
    </Box>
  );
}
