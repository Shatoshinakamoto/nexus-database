/**
 * File: site/assets/lab/specs/nxdb-detect-windisk.js
 * Purpose: Visual Lab spec for drive detection on Windows. It follows crates/nxdb/src/windisk.rs and the two
 *          pure rules it calls in crates/nxdb/src/storage.rs: `class_from_windows_bus` turns a disk's bus type
 *          and seek-penalty answer into a drive class, and `windows_disk_key` turns the physical disk numbers
 *          under a volume into one key, so every volume on one disk shares one wear budget.
 * Inputs:  slider values (bus type number, number of disks under the volume) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `class_from_windows_bus` (bus 17 = NVMe, 9 = network, 12 to 15 = unknown, any
 *          other bus decided by the seek-penalty answer; the bus names are the ones in its comment),
 *          `windows_disk_key` (1 to 8 disks, sorted, no repeats, "pd" prefix), `MAX_EXTENTS` (32),
 *          `MAX_DISK_NUMBER` (1023), and `DeviceClass::typical` (planning figures: NVMe 5,000 MB/s and 80 us,
 *          SSD 500 and 100, hard disk 150 and 8,000, network 100 and 2,000, unknown 200 and 1,000). Those
 *          figures are planning defaults written in the code, not measurements. The start values of the two
 *          sliders (bus 11, one disk) are examples. The code has no default for them: Windows gives the answers.
 */

/** `DeviceClass::typical`: sequential read MB/s, one small random read in microseconds, avoid_random. */
const CLASSES = {
  nvme: { name: 'NVMe SSD', seq: 5000, us: 80, avoid: false },
  ssd: { name: 'SSD (not NVMe)', seq: 500, us: 100, avoid: false },
  hdd: { name: 'Hard disk', seq: 150, us: 8000, avoid: true },
  network: { name: 'Network', seq: 100, us: 2000, avoid: true },
  unknown: { name: 'Unknown', seq: 200, us: 1000, avoid: true },
};
/** Bus names from the comment of `class_from_windows_bus`. A number that is not listed there has no name here. */
const BUS_NAMES = {
  1: 'SCSI', 3: 'ATA', 7: 'USB', 8: 'RAID', 9: 'iSCSI', 10: 'SAS', 11: 'SATA', 12: 'SD card', 13: 'MMC card',
  14: 'virtual disk', 15: 'virtual disk', 16: 'Storage Spaces', 17: 'NVMe',
};
/** `windows_disk_key`: no key for more than 8 disks. */
const MAX_KEY_DISKS = 8;

export default {
  id: 'nxdb-detect-windisk',
  title: 'Finding the physical disk under a Windows path',
  summary: 'On Windows, NXDB asks which physical disk holds a path, how it connects to the computer and whether reads must wait for a moving part (a seek penalty). It needs no administrator rights and writes nothing. The answers give the drive class and one key per disk, so two drive letters on one disk share one write budget.',
  status: 'on',
  statusNote: 'Runs by default on Windows inside storage::detect_class, for example for nxdb detect PATH. It is not compiled on other systems. The read speed shown is the planning figure for the drive class, not a measurement.',
  sources: [
    { path: 'crates/nxdb/src/windisk.rs', symbols: ['profile', 'volume_disks', 'disk_facts', 'open_query', 'MAX_EXTENTS', 'MAX_DISK_NUMBER'] },
    { path: 'crates/nxdb/src/storage.rs', symbols: ['class_from_windows_bus', 'windows_disk_key', 'detect_class', 'DeviceClass', 'typical'] },
    { path: 'crates/nxdb/src/wear.rs', symbols: ['drive_key', 'volume_key'] },
  ],
  formula: 'class: bus 17 = NVMe; bus 9 = network; bus 12 to 15 = unknown; any other bus: seek penalty = hard disk, no seek penalty = SSD, no answer = unknown.  key = "pd" + the sorted disk numbers, for 1 to 8 disks',
  archetype: 'pipeline',
  nodes: ['Path on Windows', 'Two disk questions', 'Drive class', 'Shared disk key'],
  controls: [
    { id: 'bus', label: 'Bus type number', min: 1, max: 17, step: 1, value: 11 },
    { id: 'disks', label: 'Disks under the volume', min: 1, max: 10, step: 1, value: 1 },
  ],
  modes: [
    { id: 'no-seek', label: 'No seek penalty' },
    { id: 'seek', label: 'Seek penalty' },
    { id: 'no-answer', label: 'No seek-penalty answer' },
  ],

  /**
   * @param {{bus:number, disks:number}} p Clean slider values.
   * @param {string} mode 'no-seek', 'seek' or 'no-answer': what Windows says about a seek penalty.
   */
  model(p, mode) {
    // class_from_windows_bus: the match arms in the same order as the code.
    let cls = 'unknown';
    let rule = 'no answer';
    if (p.bus === 17) { cls = 'nvme'; rule = 'bus type'; }
    else if (p.bus === 9) { cls = 'network'; rule = 'bus type'; }
    else if (p.bus >= 12 && p.bus <= 15) { cls = 'unknown'; rule = 'bus type'; }
    else if (mode === 'seek') { cls = 'hdd'; rule = 'seek penalty'; }
    else if (mode === 'no-seek') { cls = 'ssd'; rule = 'seek penalty'; }
    const c = CLASSES[cls];
    const busName = BUS_NAMES[p.bus] ? `${p.bus} (${BUS_NAMES[p.bus]})` : `${p.bus} (another bus)`;
    const seekWord = mode === 'seek' ? 'yes' : (mode === 'no-seek' ? 'no' : 'no answer');
    // DeviceProfile::typical(class): the unknown class gets careful figures (avoid_random is true) because the
    // code could not tell what the drive is, so it is shown as a warning. That colour is this lab's mapping.
    const classState = cls === 'unknown' ? 'warn' : 'ok';

    // windows_disk_key: sorted, no repeats, None for no disks or more than 8. The example disks are 0, 1, 2, ...
    const hasKey = p.disks <= MAX_KEY_DISKS;
    const numbers = [];
    for (let i = 0; i < p.disks; i++) numbers.push(i);
    const key = hasKey ? `pd${numbers.join('_')}` : 'none';
    const keyState = hasKey ? 'ok' : 'warn';

    let classText = 'This bus type does not settle the class, and Windows gave no seek-penalty answer. The class is unknown, so careful figures are used: many small reads at random places are avoided.';
    if (p.bus === 17) classText = 'Bus type 17 is NVMe. That settles the class, whatever the seek-penalty answer is.';
    else if (p.bus === 9) classText = 'Bus type 9 is iSCSI, a disk reached over a network. The class is network, whatever the seek-penalty answer is.';
    else if (rule === 'bus type') classText = 'Bus types 12 and 13 are SD and MMC cards, whose endurance is not known. Bus types 14 and 15 are virtual disks, which hide what is behind them. So the class is unknown, whatever the seek-penalty answer is.';
    else if (cls === 'hdd') classText = 'This bus type does not settle the class, so the seek-penalty answer does. A seek penalty means a spinning hard disk.';
    else if (cls === 'ssd') classText = 'This bus type does not settle the class, so the seek-penalty answer does. No seek penalty means a solid-state drive (SSD).';

    let keyText = 'The key is the letters pd and the disk number. Every volume on this disk gets the same key, so two drive letters on one disk share one daily write budget.';
    if (!hasKey) keyText = 'A key for more than 8 disks would be too long to be useful, so none is made. The wear ledger then falls back to a key made from the file system name or the drive letter.';
    else if (p.disks > 1) keyText = 'The volume spans several disks, so the key lists their numbers in order, each one once. The drive class still comes from the first disk only.';

    return {
      metric: { label: 'Planning read speed', value: c.seq, unit: 'MB/s' },
      steps: [
        {
          title: 'Find the physical disks under the path',
          text: `Windows is asked which volume holds the path, then which physical disks hold that volume. Each device is opened for questions only, with no read or write rights, so no administrator account is needed. Here the volume sits on ${p.disks} disk${p.disks === 1 ? '' : 's'}.`,
          node: 0,
          state: 'ok',
          kv: [['Disks under the volume', String(p.disks)], ['Most disk entries read', '32'], ['Highest disk number taken', '1,023']],
        },
        {
          title: 'Ask the first disk two questions',
          text: 'The first disk is asked for its bus type, which is how it connects to the computer, and whether it has a seek penalty. A seek penalty means a moving part must travel to the data before it can be read.',
          node: 1,
          state: 'ok',
          kv: [['Bus type', busName], ['Seek penalty', seekWord]],
        },
        {
          title: 'Pick the drive class',
          text: classText,
          node: 2,
          state: classState,
          kv: [['Drive class', c.name, classState === 'ok' ? 'good' : 'warn'], ['Decided by', rule]],
        },
        {
          title: 'Attach the planning figures for the class',
          text: `Until a read probe measures the drive, the planner uses fixed figures for its class. They are typical values written in the code, not measurements of this disk.${c.avoid ? ' For this class the planner avoids many small reads at random places.' : ''}`,
          node: 2,
          state: classState,
          kv: [['Planning read speed', `${c.seq} MB/s`], ['One small random read', `${c.us} µs`], ['Avoid random reads', c.avoid ? 'yes' : 'no']],
        },
        {
          title: 'Build one key for the physical disk',
          text: keyText,
          node: 3,
          state: keyState,
          kv: [['Disk key', key, hasKey ? 'good' : 'warn'], ['Most disks in one key', '8']],
        },
      ],
    };
  },

  // Worked by hand from class_from_windows_bus, windows_disk_key and DeviceClass::typical.
  // 1. Bus 17 with a seek penalty: the first arm matches, NVMe, 5,000 MB/s. One disk: key pd0.
  // 2. Bus 11 (SATA) with a seek penalty: no bus arm matches, (_, Some(true)) gives hard disk, 150 MB/s.
  // 3. Bus 11 with no seek penalty: (_, Some(false)) gives SSD, 500 MB/s.
  // 4. Bus 11 with no answer: the last arm gives unknown, 200 MB/s, shown as a warning.
  // 5. Bus 9 (iSCSI) on 2 disks: network, 100 MB/s. Key pd0_1, still fine.
  // 6. Bus 13 (MMC) on 9 disks: 12 to 15 gives unknown, 200 MB/s. 9 disks is more than 8, so there is no key.
  checks: [
    { params: { bus: 17, disks: 1 }, mode: 'seek', metric: 5000, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bus: 11, disks: 1 }, mode: 'seek', metric: 150, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bus: 11, disks: 1 }, mode: 'no-seek', metric: 500, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bus: 11, disks: 1 }, mode: 'no-answer', metric: 200, states: ['ok', 'ok', 'warn', 'warn', 'ok'] },
    { params: { bus: 9, disks: 2 }, mode: 'no-seek', metric: 100, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bus: 13, disks: 9 }, mode: 'no-seek', metric: 200, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
  ],
};
