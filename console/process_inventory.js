'use strict';

const MAX_PROCESSES = 20000;

class ProcessInventory extends Map {
    constructor(maxProcesses = MAX_PROCESSES) {
        super();
        if (!Number.isSafeInteger(maxProcesses) || maxProcesses < 1 || maxProcesses > MAX_PROCESSES) {
            throw new RangeError(`maxProcesses must be in [1, ${MAX_PROCESSES}]`);
        }
        this.maxProcesses = maxProcesses;
        this.evicted = 0;
    }

    set(key, value) {
        if (!this.has(key) && this.size >= this.maxProcesses) {
            const oldestKey = this.keys().next().value;
            this.delete(oldestKey);
            this.evicted += 1;
        }
        return super.set(key, value);
    }

    metadata() {
        return {
            retained: this.size,
            evicted: this.evicted,
            truncated: this.evicted > 0,
        };
    }
}

module.exports = { MAX_PROCESSES, ProcessInventory };
