/**
 * File: site/assets/lab/specs/nxdb-wear-budget.js
 * Purpose: Visual Lab spec for the drive wear budget. It follows crates/nxdb/src/wear.rs: a drive's rated
 *          endurance is spread over its rated years, this database may use a share of each day's part, and a
 *          write is allowed, flagged or refused against that budget.
 * Inputs:  slider values (drive size, share, bytes already written today) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `Rating::typical` (NVMe: 600 TB written per TB of capacity over 5 years),
 *          `Rating::daily_bytes` (365.25 days a year), `DEFAULT_SHARE_PCT` (10), `Ledger::charge`.
 */

const GB = 1e9;
/** The size of the one write this lab asks for. Fixed so three sliders are enough. */
const ASK_GB = 8;

export default {
  id: 'nxdb-wear-budget',
  title: 'Daily write budget for a drive',
  summary: 'NXDB spreads a drive\'s rated endurance over its rated years and lets the database use a share of each day\'s part. Background writers are refused once that share is used. A job you start yourself is allowed and flagged, unless you ask for refusal too.',
  status: 'opt-in',
  statusNote: 'The ledger is used only when a command is given --wear-ledger FILE. Refusing your own jobs also needs --enforce-wear.',
  sources: [
    { path: 'crates/nxdb/src/wear.rs', symbols: ['DEFAULT_SHARE_PCT', 'typical', 'daily_bytes', 'budget', 'charge', 'WriteKind'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['enforce'] },
  ],
  formula: 'budget = capacity_TB × 600 TB × 1e12 ÷ (5 × 365.25 days) × share ÷ 100;  over = used_today + asked > budget',
  archetype: 'tiers',
  nodes: ['Drive rating', 'Wear per day', 'Database share', 'Write decision'],
  controls: [
    { id: 'capacity', label: 'Drive size', min: 0.25, max: 8, step: 0.25, value: 1, unit: 'TB' },
    { id: 'share', label: 'Share of daily wear', min: 1, max: 50, step: 1, value: 10, unit: '%' },
    { id: 'used', label: 'Written so far today', min: 0, max: 100, step: 1, value: 20, unit: 'GB' },
  ],
  modes: [
    { id: 'background', label: 'Background writer' },
    { id: 'operator', label: 'Job you start' },
    { id: 'operator-enforce', label: 'Your job, enforced' },
  ],

  /**
   * @param {{capacity:number, share:number, used:number}} p Clean slider values.
   * @param {string} mode 'background', 'operator' or 'operator-enforce'.
   */
  model(p, mode) {
    // Rating::typical for an NVMe drive: 600 TB written per TB of capacity, over 5 years.
    const enduranceTb = 600 * p.capacity;
    // Rating::daily_bytes: the endurance spread evenly over the rated years.
    const dailyBytes = (enduranceTb * 1e12) / (5 * 365.25);
    // DriveWear::budget: this database's share of one day, cut to whole bytes like the `as u64` cast.
    const budget = Math.floor((dailyBytes * p.share) / 100);
    const usedBefore = p.used * GB;
    const asked = ASK_GB * GB;
    // Ledger::charge: over budget when today's total plus this write passes the budget.
    const over = usedBefore + asked > budget;
    const operator = mode !== 'background';
    const enforce = mode === 'operator-enforce';
    const allowed = !over || (operator && !enforce);
    const usedAfter = allowed ? usedBefore + asked : usedBefore;
    const state = !allowed ? 'bad' : (over ? 'warn' : 'ok');
    const verdict = !allowed ? 'Refused, nothing charged' : (over ? 'Allowed, flagged over budget' : 'Allowed');

    const meter = {
      title: 'Today against the budget',
      total: Math.max(budget, usedBefore + asked),
      parts: [
        { value: usedBefore, cls: 'used' },
        { value: asked, cls: !allowed ? 'over' : (over ? 'warn' : 'ok') },
      ],
      marks: [{ value: budget }],
      left: `Written ${p.used} GB + asked ${ASK_GB} GB`,
      right: `Budget ${(budget / GB).toFixed(2)} GB`,
    };

    return {
      metric: { label: 'Budget per day', value: budget / GB, unit: 'GB' },
      steps: [
        {
          title: 'Rate the drive',
          text: `With no datasheet value set, an NVMe drive is rated at 600 TB written for each TB of size, over 5 years. A ${p.capacity} TB drive gets ${enduranceTb} TB.`,
          node: 0,
          state: 'ok',
          kv: [['Rated endurance', `${enduranceTb} TB`], ['Rated over', '5 years']],
        },
        {
          title: 'Spread it over the rated days',
          text: 'The endurance is divided evenly by 5 years of 365.25 days. That is how much the maker expects the drive to take in one day.',
          node: 1,
          state: 'ok',
          kv: [['Rated wear per day', `${(dailyBytes / GB).toFixed(2)} GB`]],
        },
        {
          title: 'Take the database\'s share',
          text: `NXDB may use ${p.share} % of one day's wear. The default share is 10 %. The rest is left for everything else on the drive.`,
          node: 2,
          state: 'ok',
          kv: [['Share', `${p.share} %`], ['Budget today', `${(budget / GB).toFixed(2)} GB`]],
        },
        {
          title: 'Ask to write',
          text: operator
            ? `A job you started asks to write ${ASK_GB} GB. Over budget it is ${enforce ? 'refused because --enforce-wear is set' : 'still allowed, and marked as over budget'}.`
            : `A background writer asks to write ${ASK_GB} GB. Background writes are refused as soon as the day's total would pass the budget.`,
          node: 3,
          state,
          kv: [['Written before', `${p.used} GB`], ['Asked', `${ASK_GB} GB`], ['Over budget', over ? 'yes' : 'no', over ? 'warn' : 'good'], ['Decision', verdict, state === 'ok' ? 'good' : state]],
          meter,
        },
        {
          title: 'Update today\'s ledger',
          text: allowed
            ? 'The bytes are added to today\'s count for this drive, so the next writer sees them.'
            : 'A refused write is not counted. Today\'s total stays where it was.',
          node: 3,
          state,
          kv: [['Written after', `${usedAfter / GB} GB`], ['Decision', verdict, state === 'ok' ? 'good' : state]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from the constants in wear.rs.
  // 1 TB NVMe: 600e12 / (5 * 365.25) = 328,542,094,455.85 bytes a day; 10 % = 32.854 GB.
  // 20 GB + 8 GB = 28 GB is under 32.854 GB, so the write is allowed.
  // 30 GB + 8 GB = 38 GB is over, so a background write is refused and an operator write is flagged.
  checks: [
    { params: { capacity: 1, share: 10, used: 20 }, mode: 'background', metric: 32.8542, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { capacity: 1, share: 10, used: 30 }, mode: 'background', metric: 32.8542, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { capacity: 1, share: 10, used: 30 }, mode: 'operator', metric: 32.8542, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { capacity: 1, share: 10, used: 30 }, mode: 'operator-enforce', metric: 32.8542, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { capacity: 2, share: 5, used: 0 }, mode: 'background', metric: 32.8542, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
