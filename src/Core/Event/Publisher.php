<?php

declare(strict_types=1);

namespace SiloKit\Core\Event;

use SiloKit\Contracts\Event\BrokerPublisher;

/**
 * Delivers one envelope to the broker or consumers. Delivery is at least once: consumers must
 * deduplicate by event_id and record that atomically with their own effect. Core's in-process
 * publisher (Dispatcher); an out-of-process one, such as a framework's message bus, implements the
 * contracts BrokerPublisher, which the relay accepts.
 */
interface Publisher extends BrokerPublisher
{
}
