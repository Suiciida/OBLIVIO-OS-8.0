// OBLIVIO communication panel for KubeJS 6 / Minecraft 1.20.1.
const VesperHudString = Java.loadClass('com.mojang.brigadier.arguments.StringArgumentType');
const vesperHudMessages = new Map();
let vesperHudBelladonnaSent = false;
// Orthographic render from Belladonna.cpmmodel, grouped into solid regions.
const vesperPortraitSize = 24;
const vesperPortraitColors = {"a":"#1c151e","b":"#2e2530","c":"#49313b","d":"#592039","e":"#762344","f":"#9c3557","g":"#ba6659","h":"#8f5532","i":"#b67042","j":"#d99863","k":"#53505a","l":"#766672","m":"#ba4b68"};
const vesperPortraitLayout = {
    a: [[8,7,8,5], [19,11,3,7], [2,11,3,5], [11,3,2,4], [6,18,4,2], [14,18,4,2], [6,7,1,7], [17,7,1,7], [12,13,3,2], [19,18,2,3], [0,22,3,2], [21,22,3,2], [4,16,1,5], [7,5,1,3], [16,5,1,3], [18,11,1,3], [10,13,1,3], [2,16,1,3], [18,19,1,3], [5,20,3,1], [3,9,1,2], [7,11,1,2], [16,11,1,2], [5,12,1,2], [11,12,2,1], [9,16,1,2], [14,16,1,2], [1,20,1,2], [22,20,2,1], [6,22,1,2], [17,22,1,2], [3,23,2,1], [19,23,2,1], [8,6,1,1], [10,6,1,1], [13,6,1,1], [15,6,1,1], [20,9,1,1], [2,10,1,1], [21,10,1,1], [9,12,1,1], [14,12,1,1], [11,13,1,1], [7,14,1,1], [16,14,1,1], [13,15,1,1], [3,17,1,1], [8,17,1,1], [15,17,1,1], [9,20,1,1], [15,20,1,1], [17,20,1,1], [5,21,1,1], [7,21,1,1], [22,21,1,1], [9,23,1,1]],
    d: [[5,15,3,3], [16,15,3,3], [4,7,2,4], [18,7,2,4], [8,13,2,3], [15,13,1,4], [7,8,1,3], [16,8,1,3], [11,17,1,3], [1,14,1,2], [12,15,1,2], [4,21,1,2], [19,21,1,2], [5,22,1,2], [18,22,1,2], [15,23,2,1], [20,10,1,1], [5,11,1,1], [10,12,1,1], [13,12,1,1], [11,14,1,1], [14,15,1,1], [8,16,1,1], [5,18,1,1], [18,18,1,1], [3,19,1,1], [12,20,1,1], [14,20,1,1], [8,23,1,1]],
    e: [[8,20,1,1], [16,20,1,1], [7,23,1,1]],
    h: [[8,21,9,2], [10,23,5,1], [11,15,1,2], [12,19,2,1], [10,20,2,1], [10,16,1,1], [13,16,1,1], [5,19,1,1], [13,20,1,1], [6,21,1,1], [17,21,1,1], [7,22,1,1]],
    i: [[12,17,2,2], [10,17,1,3]],
    k: [[7,4,2,1], [15,4,2,1], [5,14,2,1], [17,14,2,1], [8,12,1,1], [15,12,1,1], [7,13,1,1], [16,13,1,1], [3,16,1,1], [3,18,1,1], [21,18,1,1]]
};
function buildVesperPortrait() {
    const parts = {};
    let color, rectangles, index, rect, x, y, right, bottom;
    for (color in vesperPortraitLayout) {
        rectangles = vesperPortraitLayout[color];
        for (index = 0; index < rectangles.length; index++) {
            rect = rectangles[index];
            x = Math.round(rect[0] * 32 / vesperPortraitSize);
            y = Math.round(rect[1] * 32 / vesperPortraitSize);
            right = Math.round((rect[0] + rect[2]) * 32 / vesperPortraitSize);
            bottom = Math.round((rect[1] + rect[3]) * 32 / vesperPortraitSize);
            parts['vesper_msg_portrait_' + color + '_' + index] = {
                type: 'rectangle', x: 29 + x, y: 28 + y, w: right - x, h: bottom - y,
                color: vesperPortraitColors[color], z: 4
            };
        }
    }
    return parts;
}
const vesperPortraitParts = buildVesperPortrait();

function vesperHudWrap(message) {
    const lines = [];
    let line = '';
    for (const word of message.trim().split(/\s+/)) {
        let chars = Array.from(word);
        if (line && Array.from(line).length + chars.length + 1 > 25) {
            lines.push(line);
            line = '';
        }
        while (chars.length > 25) {
            lines.push(chars.slice(0, 25).join(''));
            chars = chars.slice(25);
        }
        line += (line ? ' ' : '') + chars.join('');
    }
    if (line) lines.push(line);
    return lines;
}

function vesperHudAlias(server, owner) {
    if (typeof owner !== 'string' || !/^[A-Za-z0-9_]{1,16}$/.test(owner)) return '';
    const sender = server.getPlayerList().getPlayerByName(owner);
    if (!sender) return '';
    const display = String(sender.getPersistentData().getString('fakename'))
        .replace(/[§&][0-9a-fk-orx]/gi, '')
        .replace(/:[A-Za-z0-9_-]+:/g, '')
        .replace(/[\x00-\x1f\x7f]/g, '')
        .trim();
    return Array.from(display).slice(0, 23).join('');
}

function vesperHudShowMessage(server, player, payload) {
    if (!payload || typeof payload.text !== 'string' || !payload.text.trim() ||
        payload.text.length > 240 || !Number.isInteger(payload.duration) ||
        payload.duration < 3 || payload.duration > 30) return 0;

    const alias = vesperHudAlias(server, payload.sender);
    const lines = vesperHudWrap(payload.text);
    const height = Math.max(72, 48 + lines.length * 11);
    const timer = {type: 'rectangle', x: 75, y: 7 + height, w: 139, h: 1, color: '#B9486D', z: 3};
    const panel = {
        vesper_msg_emblem: {remove: true},
        vesper_msg_bg: {remove: true},
        vesper_msg_edge: {remove: true},
        vesper_msg_frame: {remove: true},
        vesper_msg_badge: {remove: true},
        vesper_shell_cap: {type: 'rectangle', x: 23, y: 14, w: 194, h: 2, color: '#EE291726', z: 1},
        vesper_shell_upper: {type: 'rectangle', x: 19, y: 16, w: 202, h: 4, color: '#F2221722', z: 1},
        vesper_shell_body: {type: 'rectangle', x: 16, y: 20, w: 208, h: height - 12, color: '#F218111B', z: 1},
        vesper_shell_lower: {type: 'rectangle', x: 19, y: height + 8, w: 202, h: 4, color: '#F2221722', z: 1},
        vesper_shell_foot: {type: 'rectangle', x: 23, y: height + 12, w: 194, h: 2, color: '#EE291726', z: 1},
        vesper_shell_accent: {type: 'rectangle', x: 24, y: 14, w: 48, h: 1, color: '#D76888', z: 3},
        vesper_portrait_top: {type: 'rectangle', x: 33, y: 23, w: 24, h: 4, color: '#652D48', z: 2},
        vesper_portrait_mid: {type: 'rectangle', x: 25, y: 27, w: 40, h: 34, color: '#3A2235', z: 2},
        vesper_portrait_foot: {type: 'rectangle', x: 33, y: 61, w: 24, h: 4, color: '#652D48', z: 2},
        vesper_portrait_left: {type: 'rectangle', x: 25, y: 34, w: 1, h: 14, color: '#AD496E', z: 3},
        vesper_portrait_right: {type: 'rectangle', x: 64, y: 43, w: 1, h: 14, color: '#AD496E', z: 3},
        vesper_msg_sender: {type: 'text', x: 75, y: 22, text: 'O B L I V I O', color: '#F28CA7', z: 3},
        vesper_msg_alias: {type: 'text', x: 75, y: 34, text: alias, visible: !!alias,
            color: '#CCA0B6', scale: 0.8, z: 3},
        vesper_msg_body: {type: 'text', x: 75, y: alias ? 47 : 37, textLines: lines, color: '#FAEDF5', lineSpacing: 2, scale: 0.9, z: 3},
        vesper_timer_track: {type: 'rectangle', x: 75, y: 7 + height, w: 139, h: 1, color: '#4C293D', z: 2},
        vesper_msg_timer: timer
    };
    for (const name of Object.keys(vesperPortraitParts)) panel[name] = vesperPortraitParts[name];
    player.paint(panel);
    if (!vesperHudBelladonnaSent) {
        vesperHudBelladonnaSent = true;
        console.info('[VESPER HUD] Belladonna V3.7 enviada pelo comando.');
    }

    const id = String(player.uuid);
    const notification = {};
    const totalTicks = payload.duration * 20;
    vesperHudMessages.set(id, notification);
    let remaining = totalTicks;
    function updateTimer() {
        if (vesperHudMessages.get(id) !== notification) return;
        remaining -= 10;
        if (remaining > 0) {
            player.paint({vesper_msg_timer: {w: Math.ceil(timer.w * remaining / totalTicks)}});
            server.scheduleInTicks(10, updateTimer);
            return;
        }
        vesperHudMessages.delete(id);
        const objects = {};
        for (const name of Object.keys(panel)) objects[name] = {remove: true};
        player.paint(objects);
    }
    server.scheduleInTicks(10, updateTimer);
    return 1;
}

PlayerEvents.loggedOut(event => {
    vesperHudMessages.delete(String(event.player.uuid));
});

console.info('[VESPER HUD] V3.7 Painel Belladonna sem textura carregado.');

const vesperProcedureHud = new Map();
const vesperProcedureIds = ['vesper_proc_bg', 'vesper_proc_cap', 'vesper_proc_accent',
    'vesper_proc_title', 'vesper_proc_detail', 'vesper_proc_track', 'vesper_proc_progress'];
const vesperProcedureLabels = {
    lock: ['PARALISIA NEURAL', 'Controle motor suspenso', '#E585AB'],
    release: ['CONTROLE RESTAURADO', 'Restrição encerrada', '#D1A9EF'],
    fusion: ['SIMBIOSE OBLIVIO', '', '#F28CA7'],
    complete: ['SIMBIOSE COMPLETA', 'Ligamento confirmado', '#D1A9EF'],
    partial: ['SIMBIOSE INCOMPLETA', 'Nem todas as peças foram ligadas', '#F2BA80'],
    interrupt: ['SIMBIOSE INTERROMPIDA', 'Procedimento encerrado', '#F2BA80']
};

// Branches are specified as distances from the left or right screen edge.
const vesperVeins = [
    [0, 51, 13, 55, 0, 2.3], [13, 55, 24, 50, 0, 1.9],
    [24, 50, 31, 39, 0, 1.6], [31, 39, 45, 34, 1, 1.3],
    [13, 55, 23, 65, 0, 2.0], [23, 65, 37, 73, 1, 1.6],
    [37, 73, 45, 86, 2, 1.1], [37, 73, 52, 70, 2, 1.1],
    [52, 70, 63, 76, 3, 0.8], [45, 34, 55, 23, 3, 0.8],
    [31, 39, 28, 27, 1, 1.0], [28, 27, 33, 17, 2, 0.8],
    [24, 50, 36, 53, 1, 1.2], [36, 53, 44, 48, 2, 0.9],
    [44, 48, 59, 50, 3, 0.7], [23, 65, 22, 80, 1, 1.1],
    [22, 80, 29, 94, 2, 0.9], [0, 88, 11, 87, 2, 1.4],
    [11, 87, 17, 97, 3, 0.9], [11, 87, 22, 80, 3, 0.9]
];
const vesperStains = [
    [3, 66, 13, 4, 1], [1, 70, 19, 6, 1], [4, 76, 15, 5, 2],
    [6, 81, 9, 5, 2], [8, 86, 5, 5, 2], [9, 91, 3, 6, 3],
    [17, 71, 8, 3, 2], [19, 74, 6, 3, 2], [21, 77, 4, 4, 3],
    [28, 82, 3, 3, 3], [31, 89, 2, 4, 3], [18, 99, 2, 3, 3],
    [3, 91, 4, 5, 2], [3, 96, 2, 7, 3]
];

function vesperEdgePhase(remaining) {
    return Math.min(7, Math.floor((15 - remaining) / 2));
}

// Painter evaluates these expressions client-side between server updates.
function vesperEdgeBeat(offset) {
    const wave = '(sin(time() * 7.2 + ' + offset + ') * 0.5 + 0.5)';
    return '(' + wave + ' * ' + wave + ' * ' + wave + ')';
}

function vesperEdgeInk(rgb, opacity) {
    return '#' + ('0' + Math.round(opacity * 255).toString(16)).slice(-2) + rgb;
}

function vesperProcedureEdges(paint, mode, phase, bright, fading) {
    const fusion = mode === 'fusion';
    const locked = mode === 'lock';
    const depth = fusion ? phase : locked ? (bright ? 4 : 2) : -1;
    const opacity = fading ? 0.23 : fusion ? 0.58 + phase * 0.055 : bright ? 0.95 : 0.62;
    const veinTone = fusion ? '900c2e' : 'b270e8';
    const glowTone = fusion ? '650820' : '802ac0';
    let side, i, item, id, y, x, endX, glowId, beat, glow, color, growth, reach, tip, endY, swell;
    for (side = 0; side < 2; side++) {
        beat = vesperEdgeBeat(side * 0.42);
        color = vesperEdgeInk(veinTone, opacity * 0.89);
        glow = vesperEdgeInk(glowTone, opacity * 0.34);
        y = side === 0 ? '$screenH * 0.16 + ' : '$screenH * 0.26 + ';
        id = 'vesper_proc_edge_' + side;
        paint[id] = depth >= 0
            ? {type: 'gradient', x: side === 0 ? 0 : '$screenW - 21', y: y + '22',
                w: 21, h: 89, colorL: side === 0 ? glow : '#001A101D',
                colorR: side === 0 ? '#001A101D' : glow, z: 0}
            : {remove: true};
        for (i = 0; i < vesperVeins.length; i++) {
            item = vesperVeins[i];
            id = 'vesper_proc_vein_' + side + '_' + i;
            glowId = 'vesper_proc_glow_' + side + '_' + i;
            growth = depth - item[4] * 2;
            x = side === 0 ? item[0] : '$screenW - ' + item[0];
            // A newly exposed branch lengthens and recoils slightly with each pulse.
            reach = fusion && growth === 0 ? '(0.66 + 0.28 * ' + beat + ')' : '(0.93 + 0.07 * ' + beat + ')';
            tip = item[0] + ' + (' + (item[2] - item[0]) + ') * ' + reach;
            endX = side === 0 ? tip : '$screenW - (' + tip + ')';
            endY = y + item[1] + ' + (' + (item[3] - item[1]) + ') * ' + reach;
            paint[id] = growth >= 0
                ? {type: 'line', x: x, y: y + item[1], x2: endX, y2: endY,
                    size: item[5] + ' + ' + (item[5] * 0.48) + ' * ' + beat, color: color, z: 0.2}
                : {remove: true};
            if (item[5] >= 1.5) {
                paint[glowId] = growth >= 0
                    ? {type: 'line', x: x, y: y + item[1], x2: endX, y2: endY,
                        size: (item[5] + 2.5) + ' + 2 * ' + beat, color: glow, z: 0.1}
                    : {remove: true};
            }
        }
        for (i = 0; i < vesperStains.length; i++) {
            item = vesperStains[i];
            id = 'vesper_proc_stain_' + side + '_' + i;
            x = side === 0 ? item[0] : '$screenW - ' + (item[0] + item[2]);
            growth = depth - item[4] * 2;
            swell = growth === 0 ? '(0.62 + 0.30 * ' + beat + ')' : '(0.88 + 0.22 * ' + beat + ')';
            paint[id] = fusion && growth >= 0
                ? {type: 'rectangle', x: x, y: y + item[1],
                    w: item[2] + ' * ' + swell, h: item[3] + ' * ' + swell,
                    color: vesperEdgeInk(i < 6 ? '780b26' : '470615', opacity * 0.84), z: 0.3}
                : {remove: true};
        }
    }
}

function vesperProcedureRemove(player) {
    const clear = {};
    for (const name of vesperProcedureIds) clear[name] = {remove: true};
    vesperProcedureEdges(clear, '', 0, false);
    player.paint(clear);
}

function vesperProcedureShow(server, player, mode, remaining) {
    const id = String(player.uuid);
    const active = mode === 'lock' || mode === 'fusion';
    const fusion = mode === 'fusion';
    const labels = vesperProcedureLabels[mode];
    const phase = fusion ? vesperEdgePhase(remaining) : 0;
    const detail = fusion ? 'Integração em andamento · ' + remaining + 's' : labels[1];
    const progress = fusion ? Math.round(158 * (15 - remaining) / 15) : 0;
    const current = vesperProcedureHud.get(id);

    if (active && current && current.mode === mode) {
        current.lease = 60;
        if (fusion && current.remaining !== remaining) {
            current.remaining = remaining;
            var procedureUpdate = {
                vesper_proc_detail: {text: detail},
                vesper_proc_progress: {w: progress}
            };
            if (current.phase !== phase) {
                current.phase = phase;
                vesperProcedureEdges(procedureUpdate, mode, phase, false);
            }
            player.paint(procedureUpdate);
        }
        return;
    }

    const record = {mode: mode, remaining: remaining, phase: phase, lease: active ? 60 : 40};
    vesperProcedureHud.set(id, record);
    const overlay = {
        vesper_proc_bg: {type: 'rectangle', alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 88', y: '$screenH - 91', w: 176, h: 39, color: '#EE19101B', z: 1},
        vesper_proc_cap: {type: 'rectangle', alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 84', y: '$screenH - 93', w: 168, h: 2, color: '#EE371C30', z: 1},
        vesper_proc_accent: {type: 'rectangle', alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 88', y: '$screenH - 91', w: 2, h: 39, color: labels[2], z: 2},
        vesper_proc_title: {type: 'text', centered: false, alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 79', y: '$screenH - 84', text: labels[0], color: labels[2], z: 3},
        vesper_proc_detail: {type: 'text', centered: false, alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 79', y: '$screenH - 70', text: detail, color: '#E4CDD9', scale: 0.85, z: 3},
        vesper_proc_track: {type: 'rectangle', alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 79', y: '$screenH - 57', w: 158, h: 2, color: '#513045', visible: fusion, z: 2},
        vesper_proc_progress: {type: 'rectangle', alignX: 'left', alignY: 'top', x: '$screenW * 0.5 - 79', y: '$screenH - 57', w: progress, h: 2, color: '#CD5279', visible: fusion, z: 3}
    };
    const fading = !active && current && (current.mode === 'lock' || current.mode === 'fusion');
    vesperProcedureEdges(overlay, fading ? current.mode : mode, fading ? current.phase : phase,
        mode === 'lock', fading);
    player.paint(overlay);

    server.scheduleInTicks(5, () => {
        if (vesperProcedureHud.get(id) === record) player.paint({vesper_proc_accent: {w: 4}});
    });
    server.scheduleInTicks(10, () => {
        if (vesperProcedureHud.get(id) !== record) return;
        const settle = {vesper_proc_accent: {w: 2}};
        if (mode === 'lock') vesperProcedureEdges(settle, mode, phase, false);
        if (fading) vesperProcedureEdges(settle, '', 0, false);
        player.paint(settle);
    });

    function expire() {
        if (vesperProcedureHud.get(id) !== record) return;
        record.lease -= 20;
        if (record.lease > 0) {
            server.scheduleInTicks(20, expire);
            return;
        }
        vesperProcedureHud.delete(id);
        vesperProcedureRemove(player);
    }
    server.scheduleInTicks(20, expire);
}

function vesperHudShowStatus(server, player, payload) {
    if (!payload || typeof payload.mode !== 'string' ||
        !Object.prototype.hasOwnProperty.call(vesperProcedureLabels, payload.mode)) return 0;
    if (payload.mode === 'fusion' && (!Number.isInteger(payload.remaining) ||
        payload.remaining < 0 || payload.remaining > 15)) return 0;
    vesperProcedureShow(server, player, payload.mode, payload.remaining);
    return 1;
}

function vesperHudPayload(raw) {
    try {
        return JSON.parse(String(raw));
    } catch (error) {
        return null;
    }
}

ServerEvents.commandRegistry(event => {
    const message = event.commands.literal('vesper_hud_message').requires(source => source.hasPermission(2));
    message.then(event.commands.argument('payload', VesperHudString.greedyString()).executes(context => {
        const source = context.getSource();
        return vesperHudShowMessage(source.getServer(), source.getPlayerOrException(),
            vesperHudPayload(VesperHudString.getString(context, 'payload')));
    }));
    event.register(message);

    const status = event.commands.literal('vesper_hud_status').requires(source => source.hasPermission(2));
    status.then(event.commands.argument('payload', VesperHudString.greedyString()).executes(context => {
        const source = context.getSource();
        return vesperHudShowStatus(source.getServer(), source.getPlayerOrException(),
            vesperHudPayload(VesperHudString.getString(context, 'payload')));
    }));
    event.register(status);
});

const VesperHudResourceLocation = Java.loadClass('net.minecraft.resources.ResourceLocation');
const vesperHudInbox = new VesperHudResourceLocation('oblivio', 'vesper_hud');
ServerEvents.customCommand('vesper_hud', event => {
    const player = event.entity;
    if (!player || !player.isPlayer()) return;
    const server = player.getServer();
    const storage = server.getCommandStorage();
    const inbox = storage.get(vesperHudInbox);
    const key = 'p' + String(player.uuid).replace(/-/g, '');
    const payload = vesperHudPayload(inbox.getString(key));
    if (!payload) return;
    const accepted = payload.mode
        ? vesperHudShowStatus(server, player, payload)
        : vesperHudShowMessage(server, player, payload);
    if (accepted !== 1) return;
    inbox.remove(key);
    storage.set(vesperHudInbox, inbox);
});

PlayerEvents.loggedOut(event => {
    vesperProcedureHud.delete(String(event.player.uuid));
});

console.info('[VESPER HUD] Painel e efeitos carregados (ponte via storage).');
