import mongoose from 'mongoose';

// A device on the monitored network. Identified by MAC when known (stable
// across DHCP address changes), otherwise by IP (e.g. seen only in traffic).
export const DEVICE_STATUSES = ['online', 'offline'];

const deviceSchema = new mongoose.Schema(
  {
    key: { type: String, required: true, unique: true }, // "mac:aa:bb:…" or "ip:10.0.0.5"
    ip: { type: String, required: true, index: true },
    mac: { type: String, default: null },
    macRandomized: { type: Boolean, default: false },
    hostname: { type: String, default: null },
    label: { type: String, default: null, maxlength: 80 }, // friendly name set by an analyst
    isSelf: { type: Boolean, default: false }, // the machine running the agent
    isGateway: { type: Boolean, default: false },
    // How we know about it: self | arp_table | arp_sweep | traffic
    methods: { type: [String], default: [] },
    source: { type: String, enum: ['live', 'replay', 'simulation'], default: 'live' },
    agentId: String,
    firstSeen: { type: Date, required: true },
    lastSeen: { type: Date, required: true, index: true },
    status: { type: String, enum: DEVICE_STATUSES, default: 'online', index: true },
    statusChangedAt: Date,
    // Last 50 availability changes, newest last.
    history: {
      type: [{ _id: false, status: String, at: Date, reason: String }],
      default: [],
    },
  },
  { timestamps: true, versionKey: false },
);

export const Device = mongoose.model('Device', deviceSchema);
