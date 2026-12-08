<?php

namespace App\Policies;

use App\Models\User;
use App\Support\AuthorizationService;

class UserPolicy
{
    public function __construct(private readonly AuthorizationService $authorization) {}

    public function viewAny(User $actor): bool
    {
        return $this->authorization->can($actor, 'users.read', $this->authorization->scopeDepartment($actor));
    }

    public function view(User $actor, User $target): bool
    {
        return $this->authorization->can($actor, 'users.read', $target->department_id);
    }

    public function update(User $actor, User $target): bool
    {
        return $this->authorization->can($actor, 'users.update', $target->department_id);
    }

    public function changeStatus(User $actor, User $target): bool
    {
        return $this->authorization->can($actor, 'users.status.update', $target->department_id);
    }

    public function assignRoles(User $actor, User $target): bool
    {
        return $this->authorization->can($actor, 'users.roles.assign', $target->department_id);
    }
}
