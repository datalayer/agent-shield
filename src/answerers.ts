/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * Who may answer an approval, as `agent_shield.approvals.model` decides it
 * in Python: from two identities a host verified, and nothing a request says
 * of itself.
 *
 * A person's own agent asks that person. An agent run as another account
 * waits on that account: the person it is, or the owners and the admins of
 * the organization it is — no other role, never an ordinary member, and never
 * the person whose call it is. The values are the ones the Python package
 * writes (`to_json`), so a record read from a store is read as it is.
 * Framework-free.
 */

/** What a principal may be. */
export const PERSON = 'person';
export const VISITOR = 'visitor';
export const CHANNEL = 'channel';
export const AGENT = 'agent';
export const PRINCIPAL_KINDS = [PERSON, VISITOR, CHANNEL, AGENT] as const;
export type PrincipalKind = (typeof PRINCIPAL_KINDS)[number];

/** The roles that answer for an organization: its owners and its admins. */
export const ORGANIZATION_OWNER = 'organization_owner';
export const ORGANIZATION_ADMIN = 'organization_admin';
export const ANSWERING_ROLES: readonly string[] = [ORGANIZATION_OWNER, ORGANIZATION_ADMIN];

/** An approval that cannot be asked as it is written. */
export class ApprovalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApprovalError';
  }
}

/** Who a turn is for, or who answers: an identity a host verified, never one it was told. */
export interface Principal {
  uid: string;
  kind: string;
  /** The account the principal acts in, where its roles hold: an organization's uid, or the person's own. */
  account_uid?: string;
  /** The agent a credential belongs to or was minted for; empty for a person's own sign-in. */
  agent_uid?: string;
  /** The roles the principal holds in `account_uid`. */
  roles?: readonly string[];
  /** What kind of credential said so: evidence for the record, never a rule. */
  credential?: string;
}

/** Who an approval waits on. */
export interface Answerers {
  /** The people who may answer, by uid. */
  people: readonly string[];
  /** `[account, role]` pairs: whoever holds the role in the account may answer. */
  roles: readonly (readonly [string, string])[];
  /** An approval for an agent run as another account: the person whose call it is never answers it. */
  excludes_asker: boolean;
}

/** What of a request says who may answer it. */
export interface AnswerableRequest {
  asker: Principal;
  run_as: string;
  /** The agent that asked. */
  agent?: string;
  answerers: Answerers;
}

const NOBODY: Answerers = Object.freeze({ people: Object.freeze([]), roles: Object.freeze([]), excludes_asker: false });

/**
 * Who answers for a call, from who asked and the account the agent is run as.
 *
 * Run as the asker's own account, the person the turn is for answers. Run as
 * another account, whoever that account is answers — the person it is, or the
 * owners and the admins of the organization it is — and never the person
 * whose call it is. A turn that is not a person's has nobody to ask on a
 * person's own agent: the answer names nobody.
 */
export function answerersFor(asker: Principal, runAs: string): Answerers {
  if (runAs !== asker.uid) {
    return {
      people: [runAs],
      roles: ANSWERING_ROLES.map(role => [runAs, role] as const),
      excludes_asker: true,
    };
  }
  if (asker.kind === PERSON && !asker.agent_uid) {
    return { people: [asker.uid], roles: [], excludes_asker: false };
  }
  return NOBODY;
}

/**
 * Who a request waits on, held within what `answerersFor` allows for who
 * asked and the run-as account: throws an `ApprovalError` in a sentence for a
 * list beyond the rule. A policy may narrow the list (the owners alone); it
 * never widens it.
 */
export function answerersChecked(request: AnswerableRequest): void {
  const waitsOn = request.answerers;
  const allowed = answerersFor(request.asker, request.run_as);
  if (waitsOn.people.length === 0 && waitsOn.roles.length === 0) {
    throw new ApprovalError('Nobody may answer this call: there is no person to ask.');
  }
  if (allowed.excludes_asker) {
    let anothers = false;
    let otherRole = false;
    for (const [account, role] of waitsOn.roles) {
      if (account !== request.run_as) {
        anothers = true;
      }
      if (!ANSWERING_ROLES.includes(role)) {
        otherRole = true;
      }
    }
    if (!waitsOn.excludes_asker || anothers) {
      throw new ApprovalError(
        "An approval for an agent run as another account waits on that account's people, never on the asker."
      );
    }
    if (otherRole) {
      throw new ApprovalError(
        'An approval for an agent run as an organization waits on its owners and admins: ' +
          'no other role answers it, and an ordinary member never does.'
      );
    }
    if (waitsOn.people.some(uid => !allowed.people.includes(uid))) {
      throw new ApprovalError(
        'An approval for an agent run as another account names nobody but that account: ' +
          'its people answer by a role they hold in it.'
      );
    }
  } else if (waitsOn.roles.length > 0 || waitsOn.people.some(uid => !allowed.people.includes(uid))) {
    throw new ApprovalError("A person's own agent asks that person, and nobody else.");
  }
}

/**
 * Why `caller` may not answer `request`, in a sentence; `null` when they may.
 *
 * Decided from the two identities alone, in this order: only a person
 * answers; never with a credential an agent holds or one minted for an agent;
 * never the agent that asked; where the approval is another account's, never
 * the person whose call it is; then a person the request waits on, or an
 * owner or an admin of the account it names, by the role it names — no other
 * role answers, whatever the request says.
 */
export function answerRefusal(request: AnswerableRequest, caller: Principal): string | null {
  if (caller.kind !== PERSON) {
    return `Only a person answers an approval: a ${caller.kind} does not.`;
  }
  if (caller.agent_uid) {
    return 'A credential an agent holds never answers an approval: a person answers from their own sign-in.';
  }
  const asker = request.asker;
  if (
    caller.uid === (request.agent ?? '') ||
    caller.uid === (asker.agent_uid ?? '') ||
    (asker.kind === AGENT && caller.uid === asker.uid)
  ) {
    return 'The agent that asked never answers its own approval.';
  }
  const answerers = request.answerers;
  if (answerers.excludes_asker && caller.uid === asker.uid) {
    return (
      'Nobody approves their own call on an agent run as another account: ' +
      "that account's owners and admins answer it, and the person who asked is never one of them for that call."
    );
  }
  if (answerers.people.includes(caller.uid)) {
    return null;
  }
  const held = caller.roles;
  if (held !== undefined && held.length > 0 && caller.account_uid) {
    for (const [account, role] of answerers.roles) {
      if (account && caller.account_uid === account && ANSWERING_ROLES.includes(role) && held.includes(role)) {
        return null;
      }
    }
  }
  return 'This approval waits on somebody else.';
}

/** Whether `caller` may answer `request` (`answerRefusal`). */
export function whoMayAnswer(request: AnswerableRequest, caller: Principal): boolean {
  return answerRefusal(request, caller) === null;
}
