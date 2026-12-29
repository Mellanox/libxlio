/*
 * SPDX-FileCopyrightText: NVIDIA CORPORATION & AFFILIATES
 * Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-only or BSD-2-Clause
 */
#ifndef XLIO_RX_CAPTURE_GATE_H
#define XLIO_RX_CAPTURE_GATE_H
#include "core/util/rx_layout_capture.h"
#include <mutex>
namespace xlio_rx_layout {
/*
 * How RX capture requests reach the packet processing code
 *
 * 1. Shared request and local gate
 *
 * Each ring has a capture slot in the private xliostat-rx.<pid> file. The slot
 * contains the request state, sample counts, and captured records. The viewer
 * changes the shared control word to request a bounded number of records.
 * That shared control word determines whether RX can make a record available
 * to the viewer.
 *
 * Each RX completion queue (CQ) also has a local atomic variable called the
 * capture gate. The gate is next to the statistics pointer that RX already
 * reads for each completion. A zero gate value disables recording. A nonzero
 * value contains the recording bit and the enabled request's generation tag.
 * The normal packet processing code checks only this local gate. It uses one
 * relaxed load and one bit test. It does not follow a pointer to the separate
 * shared capture slot when recording is disabled.
 *
 * 2. Timer updates and cache use
 *
 * The existing publisher timer runs every 10 ms, subject to thread scheduling.
 * It first cancels requests left by a viewer that has exited. It then calls
 * refresh() before the early return that can skip ordinary statistics updates.
 * Thus, capture activation does not depend on an ordinary statistics reader.
 * A new request becomes active when a scheduled timer call enables its gate.
 *
 * The registry keeps a copy of the last tag sent to each gate. If the requested
 * tag has not changed, refresh() does not read or write the gate. This avoids
 * accessing the CQ's frequently used cache line from the timer thread on
 * every timer call. Only a request change requires an update to that line.
 *
 * 3. Request validation and memory ordering
 *
 * A nonzero gate permits RX to enter the recording function. It does not, by
 * itself, permit RX to accept a sample. In the recording function, RX reads
 * the gate with acquire ordering. This read pairs with the timer's release
 * store. RX then acquires the shared request and checks that its generation
 * matches the local tag. This ordering is required on weakly ordered CPUs:
 * RX must not see a new local tag together with an older shared request state.
 *
 * RX uses that validated shared token for the complete recording attempt.
 * A compare-and-exchange operation makes the record available only if the
 * request still matches the token. A canceled or replaced request cannot
 * accept that record. When recording finishes, or the local tag is no longer
 * valid, RX clears the gate with compare-and-exchange against that tag. RX
 * must not clear the gate with an unconditional store. The timer may already
 * have enabled a newer request, and an older completion must not disable it.
 *
 * 4. Registration, destruction, and locking
 *
 * A ring registers its operational RX CQ only after all ring resources have
 * been created successfully. TX setup also creates an unused RX CQ; that CQ
 * is not registered. The fixed registry table permits one registered CQ for
 * each capture slot and does not allocate memory during registration.
 *
 * The registry mutex protects the table and the lifetime of each gate address.
 * The timer holds this mutex while it accesses a gate. It does not take a ring
 * lock, and the packet processing code does not take the registry mutex.
 * Before CQ destruction can release the gate's memory, it must unregister the
 * gate under the same mutex. Unregistration waits for any current timer access
 * to finish. The ring closes its shared slot only after CQ destruction has
 * removed the gate, so another ring cannot reuse the slot too early.
 * Local gate addresses are used only inside XLIO. They are never written to
 * the shared capture file.
 *
 * 5. Viewer sessions and fork
 *
 * A new viewer discards batches from an earlier session and creates requests
 * with new generation tags. Normal viewer exit cancels its pending requests.
 * The publisher timer cancels requests left by a killed viewer. Until the
 * timer updates a local gate, RX can still see its old tag. The shared request
 * check prevents that old tag from authorizing a canceled recording attempt.
 *
 * After fork(), the child discards the inherited publisher bookkeeping without
 * destroying it. Another parent thread may have held a registry lock when
 * the process memory was copied. Child initialization creates a new reader
 * and registry with new locks. The inherited bookkeeping remains in the child
 * until the child exits.
 */
class gate_registry {
    struct entry {
        slot *source = nullptr;
        std::atomic<uint64_t> *gate = nullptr;
        uint64_t sent = 0;
    };
    std::mutex m_lock;
    std::array<entry, max_rings> m_entries {};

public:
    // Call this only after the ring and its operational RX CQ are ready.
    // Each shared ring slot can have one registered local gate. Reject a second
    // registration for the same slot, and do not allocate a larger table.
    bool add(slot *source, std::atomic<uint64_t> &gate)
    {
        if (!source) {
            return true;
        }
        std::lock_guard<std::mutex> lock(m_lock);
        for (const auto &item : m_entries) {
            if (item.source == source) {
                return false;
            }
        }
        for (auto &item : m_entries) {
            if (!item.source) {
                item = {source, &gate, 0};
                return true;
            }
        }
        return false;
    }
    void remove(std::atomic<uint64_t> &gate)
    {
        std::lock_guard<std::mutex> lock(m_lock);
        for (auto &item : m_entries) {
            if (item.gate == &gate) {
                item = {};
            }
        }
        gate.store(0, std::memory_order_relaxed);
    }
    void refresh()
    {
        std::lock_guard<std::mutex> lock(m_lock);
        for (auto &item : m_entries) {
            if (!item.source) {
                continue;
            }
            const auto tag = request_tag(item.source->control.load(std::memory_order_acquire));
            // Compare with the registry's saved tag before accessing the CQ.
            // An unchanged request requires no read or write of the local gate.
            if (tag != item.sent) {
                // The recording function uses an acquire load of this gate.
                // Release ordering here ensures that it cannot observe this
                // tag together with a shared state older than this request.
                item.gate->store(tag, std::memory_order_release);
                item.sent = tag;
            }
        }
    }
};
} // namespace xlio_rx_layout
#endif
