// Server-side Puppet. The Pocket sends choices through the OMNIS Command Computer.
const PuppetLocation = Java.loadClass('net.minecraft.resources.ResourceLocation');
const PuppetMonster = Java.loadClass('net.minecraft.world.entity.monster.Monster');
const PuppetAabb = Java.loadClass('net.minecraft.world.phys.AABB');
const puppetInboxId = new PuppetLocation('oblivio', 'vesper_puppet');
const puppetStateId = new PuppetLocation('oblivio', 'puppet_state');
const puppetSessions = new Map();
const puppetThreats = new Map();
const puppetAttackAt = new Map();
let puppetLoadedServer;
let puppetTick = 0;

function puppetId(entity) {
    return String(entity.uuid);
}

function puppetName(player) {
    return String(player.getGameProfile().getName());
}

function puppetPlayer(server, name) {
    return server.getPlayerList().getPlayerByName(name);
}

function puppetPlayers(server) {
    return server.getPlayerList().getPlayers();
}

function puppetEligible(player) {
    return player && player.isAlive() && !player.isCreative() && !player.isSpectator();
}

function puppetOblivioMember(player) {
    const tags = player.getTags();
    return tags.contains('oblivio') || tags.contains('oblivio_member');
}

function puppetDimension(entity) {
    return String(entity.level.dimension);
}

function puppetPosition(player) {
    return {dimension: puppetDimension(player), x: player.x,
        y: player.y, z: player.z, yaw: player.yaw, pitch: player.pitch};
}

function puppetSameDimension(a, b) {
    return puppetDimension(a) === puppetDimension(b);
}

function puppetStore(server) {
    const storage = server.getCommandStorage();
    const data = storage.get(puppetStateId);
    data.putString('sessions', JSON.stringify(Array.from(puppetSessions.values())));
    storage.set(puppetStateId, data);
}

function puppetLoad(server) {
    if (puppetLoadedServer === server || (puppetLoadedServer && puppetLoadedServer.equals(server))) return;
    puppetLoadedServer = server;
    puppetSessions.clear();
    puppetThreats.clear();
    puppetAttackAt.clear();
    const saved = String(server.getCommandStorage().get(puppetStateId).getString('sessions'));
    if (!saved) return;
    try {
        const records = JSON.parse(saved);
        for (const session of records) puppetSessions.set(session.id, session);
    } catch (error) {
        console.error('[VESPER PUPPET] Não foi possível ler as sessões salvas: ' + error);
    }
}

function puppetReturn(server, member, origin) {
    if (!puppetEligible(member) || !origin) return false;
    return server.runCommandSilent('execute in ' + origin.dimension + ' run tp ' + puppetName(member) + ' ' +
        origin.x + ' ' + origin.y + ' ' + origin.z + ' ' + origin.yaw + ' ' + origin.pitch) > 0;
}

function puppetEnd(server, session, member) {
    if (session.mode === 'toy' && !puppetReturn(server, member, session.origin)) {
        session.returnPending = true;
    } else {
        puppetSessions.delete(session.id);
        puppetAttackAt.delete(session.id);
        if (member) {
            if (session.sneaking) member.setShiftKeyDown(false);
            member.removeTag('vesper_puppet_active');
            member.removeTag('vesper_puppet_body');
        }
    }
    puppetStore(server);
}

function puppetMoveResult(server, member, dx, dy, dz, facing) {
    const level = member.level;
    if (!level.noCollision(member, member.boundingBox.move(dx, dy, dz))) return 'PUPPET PATH BLOCKED';
    const coordinates = [member.x + dx, member.y + dy, member.z + dz].map(value => value.toFixed(8));
    return server.runCommandSilent('execute as ' + puppetName(member) + ' at @s run tp @s ' +
        coordinates.join(' ') + (facing || '')) > 0 ? true : 'PUPPET TELEPORT FAILED';
}

function puppetStep(server, member, dx, dy, dz, facing) {
    return puppetMoveResult(server, member, dx, dy, dz, facing) === true;
}

function puppetBodyStep(server, member, direction) {
    const yaw = member.yaw * Math.PI / 180;
    const moves = {
        forward: [-Math.sin(yaw), 0, Math.cos(yaw)], back: [Math.sin(yaw), 0, -Math.cos(yaw)],
        left: [Math.cos(yaw), 0, Math.sin(yaw)], right: [-Math.cos(yaw), 0, -Math.sin(yaw)],
        up: [0, 1, 0], down: [0, -1, 0]
    };
    if (direction === 'turn_left' || direction === 'turn_right') {
        const turn = direction === 'turn_left' ? -30 : 30;
        return server.runCommandSilent('execute as ' + puppetName(member) + ' at @s run tp @s ~ ~ ~ ~' + turn + ' ~') > 0 ? true : 'PUPPET TURN FAILED';
    }
    if (!Object.prototype.hasOwnProperty.call(moves, direction)) return 'INVALID PUPPET DIRECTION';
    const move = moves[direction];
    return puppetMoveResult(server, member, move[0] * 0.65, move[1] * 0.65, move[2] * 0.65);
}

function puppetAdvance(server, member, target, distance) {
    if (!puppetSameDimension(member, target)) return;
    const dx = target.x - member.x;
    const dz = target.z - member.z;
    const length = Math.sqrt(dx * dx + dz * dz);
    if (length <= distance) return;
    const step = Math.min(0.62, length - distance);
    const x = dx / length * step;
    const z = dz / length * step;
    const yaw = Math.atan2(-dx, dz) * 180 / Math.PI;
    const facing = ' ' + yaw + ' 0';
    if (puppetStep(server, member, x, 0, z, facing)) return;
    if (target.y > member.y + 0.45 && puppetStep(server, member, x, 0.6, z, facing)) return;
    puppetStep(server, member, -z, 0, x, facing);
}

function puppetFight(server, member, target, id) {
    if (!target || !target.isAlive() || !puppetSameDimension(member, target)) return;
    if (member.distanceToSqr(target) > 7.3) {
        puppetAdvance(server, member, target, 1.8);
        return;
    }
    if (!member.hasLineOfSight(target) || puppetTick < (puppetAttackAt.get(id) || 0)) return;
    puppetAttackAt.set(id, puppetTick + 20);
    member.attack(target);
}

function puppetGuardTarget(member, owner) {
    const id = puppetId(owner);
    const threat = puppetThreats.get(id);
    if (threat && threat.until < puppetTick) puppetThreats.delete(id);
    else if (threat && threat.entity.isAlive() && puppetSameDimension(threat.entity, owner) &&
        threat.entity.distanceToSqr(owner) < 400 && puppetId(threat.entity) !== puppetId(member)) return threat.entity;

    const range = 12;
    const area = new PuppetAabb(owner.x - range, owner.y - 4, owner.z - range,
        owner.x + range, owner.y + 5, owner.z + range);
    let target = null;
    let best = range * range;
    for (const mob of owner.level.getEntitiesWithin(area)) {
        if (!(mob instanceof PuppetMonster) || !mob.isAlive() || !mob.getTarget() ||
            puppetId(mob.getTarget()) !== id) continue;
        const distance = mob.distanceToSqr(owner);
        if (distance < best) {
            best = distance;
            target = mob;
        }
    }
    return target;
}

function puppetRequest(server, member, request) {
    if (!request || typeof request.owner !== 'string' || !/^[A-Za-z0-9_]{1,16}$/.test(request.owner)) return 'INVALID_REQUEST';
    puppetLoad(server);
    const id = puppetId(member);
    const current = puppetSessions.get(id);
    if (current && current.owner !== request.owner) {
        const shared = (current.owner === 'OBLV09' && request.owner === 'KORPS23') ||
            (current.owner === 'KORPS23' && request.owner === 'OBLV09');
        if (!shared || (request.action !== 'step' && request.action !== 'stop')) {
            return 'MEMBER_CONTROLLED_BY_ANOTHER_OPERATOR';
        }
    }
    if (request.action === 'stop') {
        if (!current) return 'NO_ACTIVE_SESSION';
        puppetEnd(server, current, member);
        return true;
    }
    if (!member.getTags().contains('oblivio_member')) return 'OBLIVIO_MEMBER_TAG_REQUIRED';
    if (!puppetEligible(member)) return 'MEMBER_MUST_BE_ALIVE_IN_SURVIVAL_OR_ADVENTURE';
    const owner = puppetPlayer(server, request.owner);
    if (!owner || !owner.isAlive()) return 'CONFIGURED_OPERATOR_OFFLINE_OR_DEAD';
    if (request.action === 'step') {
        if (!current || current.mode !== 'body') return 'BODY_CONTROL_NOT_ACTIVE';
        if (request.direction === 'sneak') {
            const sneaking = !current.sneaking;
            member.setShiftKeyDown(sneaking);
            current.sneaking = sneaking;
            puppetStore(server);
            return true;
        }
        const result = puppetBodyStep(server, member, request.direction);
        if (result !== true) return result;
        current.anchor = puppetPosition(member);
        puppetStore(server);
        return true;
    }
    if (current) return 'STOP_CURRENT_SESSION_FIRST';
    if (request.action !== 'body' && request.action !== 'toy' && request.action !== 'guard') return 'INVALID_ACTION';
    if (request.action === 'guard' && id === puppetId(owner)) return 'CHOOSE_ANOTHER_MEMBER_FOR_GUARD';
    const targets = [];
    if (request.action === 'toy') {
        for (const candidate of puppetPlayers(server)) {
            if (!puppetEligible(candidate) || puppetOblivioMember(candidate) || puppetId(candidate) === id || puppetId(candidate) === puppetId(owner)) continue;
            if (request.victim === 'all' || request.victim === puppetId(candidate)) targets.push(puppetId(candidate));
        }
        if (!targets.length) return 'NO_ELIGIBLE_TARGET';
    }
    puppetSessions.set(id, {id: id, member: puppetName(member), owner: request.owner, mode: request.action,
        targets: targets, origin: request.action === 'toy' ? puppetPosition(member) : null,
        anchor: request.action === 'body' ? puppetPosition(member) : null, returnPending: false});
    member.addTag('vesper_puppet_active');
    if (request.action === 'body') member.addTag('vesper_puppet_body');
    puppetStore(server);
    return true;
}

ServerEvents.customCommand('vesper_puppet', event => {
    const member = event.entity;
    if (!member || !member.isPlayer()) return;
    const server = member.getServer();
    const storage = server.getCommandStorage();
    const data = storage.get(puppetInboxId);
    const key = 'p' + puppetId(member).replace(/-/g, '');
    let request;
    try { request = JSON.parse(String(data.getString(key))); } catch (error) { return; }
    let outcome;
    try {
        outcome = puppetRequest(server, member, request);
    } catch (error) {
        console.error('[VESPER PUPPET] Falha ao executar ' + request.action + ': ' + error);
        outcome = 'SERVER_ERROR_CHECK_KUBEJS_LOG';
    }
    if (outcome === true) data.remove(key);
    else data.putString(key, 'PUPPET_ERROR_' + outcome);
    storage.set(puppetInboxId, data);
});

EntityEvents.hurt(event => {
    const victim = event.entity;
    if (!victim.isPlayer()) return;
    // KubeJS exposes the responsible entity as getActual; environmental damage has none.
    const attacker = event.source.getActual();
    if (!attacker || !attacker.isLiving() || puppetId(attacker) === puppetId(victim)) return;
    puppetThreats.set(puppetId(victim), {entity: attacker, until: puppetTick + 160});
});

EntityEvents.death(event => {
    const victim = event.entity;
    if (!victim.isPlayer()) return;
    const server = victim.getServer();
    const uuid = puppetId(victim);
    // SynthMod can cancel the death event and keep the original entity alive in Caído.
    server.scheduleInTicks(2, () => {
        if (victim.isAlive()) return;
        puppetLoad(server);
        let changed = false;
        for (const session of puppetSessions.values()) {
            if (session.mode !== 'toy' || session.targets.indexOf(uuid) < 0) continue;
            session.targets = session.targets.filter(id => id !== uuid);
            changed = true;
        }
        if (changed) puppetStore(server);
    });
});

ServerEvents.tick(event => {
    const server = event.server;
    puppetLoad(server);
    puppetTick++;
    if (puppetTick % 4 !== 0 || !puppetSessions.size) return;
    let member, owner, target, best, distance;
    for (const session of puppetSessions.values()) {
        member = puppetPlayer(server, session.member);
        if (!puppetEligible(member) || puppetId(member) !== session.id) continue;
        if (session.returnPending || !member.getTags().contains('oblivio_member') ||
            (session.mode === 'toy' && !session.targets.length)) {
            puppetEnd(server, session, member);
            continue;
        }
        if (session.mode === 'body') {
            owner = puppetPlayer(server, session.owner);
            if (!owner || !owner.isAlive()) {
                puppetEnd(server, session, member);
                continue;
            }
            if (session.sneaking && !member.isShiftKeyDown()) member.setShiftKeyDown(true);
            const anchor = session.anchor;
            if (anchor && (puppetDimension(member) !== anchor.dimension ||
                (member.x - anchor.x) ** 2 + (member.y - anchor.y) ** 2 + (member.z - anchor.z) ** 2 > 0.05 ||
                Math.abs(member.yaw - anchor.yaw) > 5 || Math.abs(member.pitch - anchor.pitch) > 5)) {
                puppetReturn(server, member, anchor);
            }
            continue;
        }
        if (session.mode === 'guard') {
            owner = puppetPlayer(server, session.owner);
            if (!puppetEligible(owner)) continue;
            target = puppetGuardTarget(member, owner);
            if (target) puppetFight(server, member, target, session.id);
            else puppetAdvance(server, member, owner, 2.4);
            continue;
        }
        target = null;
        best = Infinity;
        for (const candidate of puppetPlayers(server)) {
            const candidateId = puppetId(candidate);
            if (session.targets.indexOf(candidateId) < 0) continue;
            if (puppetOblivioMember(candidate)) {
                session.targets = session.targets.filter(id => id !== candidateId);
                puppetStore(server);
                continue;
            }
            if (!puppetEligible(candidate) || !puppetSameDimension(candidate, member)) continue;
            distance = member.distanceToSqr(candidate);
            if (distance < best) {
                best = distance;
                target = candidate;
            }
        }
        puppetFight(server, member, target, session.id);
    }
});

console.info('[VESPER PUPPET] Controle corporal, Brinquedo e Guarda carregados.');
