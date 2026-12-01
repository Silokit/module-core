<?php

declare(strict_types=1);

namespace SiloKit\Core\Module;

enum ModuleClass: string
{
    case MandatoryFoundation = 'mandatory_foundation';
    case MandatoryWhenMoneyEnabled = 'mandatory_when_money_enabled';
    case Optional = 'optional';
    case DomainTemplate = 'domain_template';
}
