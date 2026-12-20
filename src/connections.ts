/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/**
 * What a connection works on, pinned at layers: one company per team, as
 * `agent_shield.policy.connections` says it in Python.
 *
 *     {"connectionSettings": {"odoo": {"company": "Sample Company A"}}}
 *
 * The company is a name (1 to 128 characters, trimmed) or a positive id. The
 * rule is an organization's, a team's or an agent's: a person's own layer
 * never holds it. It only narrows: an inner layer names its outer layer's
 * company, or none. Two pins are the same when they are one id, or one name
 * with case aside (`sameSetting`); a name and an id are never the same pin.
 * `pinnedSetting` resolves the pin across a session's layers (outermost
 * first): the pin, `null` when none pins it, or `SettingsDisagree` when two
 * pin it differently. Framework-free.
 */

/** The rule's name in a layer. */
export const CONNECTION_SETTINGS_RULE = 'connectionSettings';
/** The settings a layer may pin, by connection. */
export const CONNECTION_SETTINGS: Readonly<Record<string, readonly string[]>> = { odoo: ['company'] };
/** The layers that may hold the rule: never a person's own. */
export const CONNECTION_SETTINGS_SCOPES = ['organization', 'team', 'agent'] as const;
/** The longest company name a pin holds. */
export const SETTING_MAX = 128;

/** A pinned value: a name or a positive id. */
export type PinnedSetting = string | number;
/** The rule as it is kept: connection, then setting, then its value. */
export type ConnectionSettings = Record<string, Record<string, PinnedSetting>>;

/** A `connectionSettings` rule that cannot be kept, said in a sentence. */
export class ConnectionSettingsRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConnectionSettingsRefused';
  }
}

/** Two layers pin one connection's setting to different values: nothing is picked. */
export class SettingsDisagree extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SettingsDisagree';
  }
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const quoted = (value: unknown): string => (typeof value === 'string' ? `'${value}'` : String(value));

function keptSetting(setting: unknown, where: string): PinnedSetting {
  if (typeof setting === 'number') {
    if (!Number.isInteger(setting)) {
      throw new ConnectionSettingsRefused(`${where} is a company's name or its id`);
    }
    if (setting < 1) {
      throw new ConnectionSettingsRefused(`${where} as an id is a positive number`);
    }
    return setting;
  }
  if (typeof setting !== 'string') {
    throw new ConnectionSettingsRefused(`${where} is a company's name or its id`);
  }
  const name = stripped(setting);
  if (!name || [...name].length > SETTING_MAX) {
    throw new ConnectionSettingsRefused(`${where} as a name is 1 to ${SETTING_MAX} characters`);
  }
  return name;
}

/** The rule as it is kept, or `ConnectionSettingsRefused`: known connections and settings, a name or a positive id. */
export function connectionSettingsRule(value: unknown, scope?: string): ConnectionSettings {
  const rule = CONNECTION_SETTINGS_RULE;
  if (scope !== undefined && !(CONNECTION_SETTINGS_SCOPES as readonly string[]).includes(scope)) {
    throw new ConnectionSettingsRefused(
      `'${rule}' is an organization's, a team's or an agent's: a person's own layer does not choose what a connection works on`
    );
  }
  if (!isObject(value) || Object.keys(value).length === 0) {
    throw new ConnectionSettingsRefused(`'${rule}' must be an object naming a connection, such as odoo`);
  }
  const kept: ConnectionSettings = {};
  for (const [server, settings] of Object.entries(value)) {
    const known = Object.prototype.hasOwnProperty.call(CONNECTION_SETTINGS, server) ? CONNECTION_SETTINGS[server] : undefined;
    if (!known) {
      throw new ConnectionSettingsRefused(
        `'${rule}' names '${server}'; the connections it pins are ${Object.keys(CONNECTION_SETTINGS).sort().join(', ')}`
      );
    }
    if (!isObject(settings) || Object.keys(settings).length === 0) {
      throw new ConnectionSettingsRefused(`'${rule}.${server}' must be an object of its settings: ${known.join(', ')}`);
    }
    const values: Record<string, PinnedSetting> = {};
    for (const [key, setting] of Object.entries(settings)) {
      if (!known.includes(key)) {
        throw new ConnectionSettingsRefused(`'${rule}.${server}' has no setting '${key}'; it has ${known.join(', ')}`);
      }
      values[key] = keptSetting(setting, `'${rule}.${server}.${key}'`);
    }
    kept[server] = values;
  }
  return kept;
}

/** What Python's `str.strip` takes off, which is not quite what `trim` does. */
const SPACES = '[\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]+';
const ENDS = new RegExp(`^${SPACES}|${SPACES}$`, 'g');
const stripped = (text: string): string => text.replace(ENDS, '');

/**
 * A name with its case aside, as Python's `str.casefold` gives it: `Straße` is `STRASSE`.
 * Letter by letter, since a word's own lower case depends on its neighbours (`ς`). The two
 * exceptions are Unicode's: a dotless `ı` is not an `i`, and Cherokee folds to its capitals.
 */
const folded = (text: string): string =>
  [...text]
    .map(letter => {
      if (letter === 'ı') {
        return letter;
      }
      return /[\u13a0-\u13fd\uab70-\uabbf]/.test(letter)
        ? letter.toUpperCase()
        : letter.toLowerCase().toUpperCase().toLowerCase();
    })
    .join('');

const settingKey = (value: unknown): string => {
  if (typeof value === 'number') {
    return `id:${value}`;
  }
  const text = stripped(String(value));
  return /^[0-9]+$/.test(text) ? `id:${text.replace(/^0+(?=[0-9])/, '')}` : `name:${folded(text)}`;
};

/** Whether two pins name the same thing as written: one id, or one name with case aside; a name is never an id. */
export const sameSetting = (left: unknown, right: unknown): boolean => settingKey(left) === settingKey(right);

const settingOf = (rules: Readonly<Record<string, unknown>> | null | undefined, server: string, key: string): unknown => {
  const settings = rules?.[CONNECTION_SETTINGS_RULE];
  if (!isObject(settings)) {
    return undefined;
  }
  const values = settings[server];
  return isObject(values) ? values[key] : undefined;
};

/**
 * The value the layers (outermost first) pin one connection's setting to: `null` when none does,
 * `SettingsDisagree` when two pin it differently. The first layer's spelling is returned.
 */
export function pinnedSetting(
  rulesOfLayers: Iterable<Readonly<Record<string, unknown>> | null | undefined>,
  server: string,
  key: string
): PinnedSetting | null {
  let found: PinnedSetting | null = null;
  for (const rules of rulesOfLayers) {
    const value = settingOf(rules, server, key);
    if (value === undefined || value === null) {
      continue;
    }
    if (found !== null && !sameSetting(found, value)) {
      throw new SettingsDisagree(`the policies of this session pin the ${server} ${key} two different ways, so none is used`);
    }
    found = found ?? (value as PinnedSetting);
  }
  return found;
}

/** The Odoo company the layers pin a session to. */
export const pinnedCompany = (
  rulesOfLayers: Iterable<Readonly<Record<string, unknown>> | null | undefined>
): PinnedSetting | null => pinnedSetting(rulesOfLayers, 'odoo', 'company');

/** Every way `rules` (the `lower` layer) names another setting than `above` (its `level`), in sentences. */
export function settingsWidening(
  rules: Readonly<Record<string, unknown>>,
  above: Readonly<Record<string, unknown>>,
  options: { lower: string; level: string }
): string[] {
  const settings = rules[CONNECTION_SETTINGS_RULE];
  const ceilings = above[CONNECTION_SETTINGS_RULE];
  if (!isObject(settings) || !isObject(ceilings)) {
    return [];
  }
  const sentences: string[] = [];
  for (const [server, values] of Object.entries(settings)) {
    for (const [key, value] of Object.entries(isObject(values) ? values : {})) {
      const ceiling = settingOf(above, server, key);
      if (ceiling !== undefined && ceiling !== null && !sameSetting(value, ceiling)) {
        sentences.push(
          `'${CONNECTION_SETTINGS_RULE}.${server}.${key}' names another ${key} than the ${options.level}'s ` +
            `(${quoted(ceiling)}); the ${options.lower} works in the ${key} its ${options.level} names, or names none`
        );
      }
    }
  }
  return sentences;
}
