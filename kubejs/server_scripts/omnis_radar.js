// Read-only radar snapshot for the OMNIS command computer.
const OmnisRadarLocation = Java.loadClass('net.minecraft.resources.ResourceLocation');
const omnisRadarKey = new OmnisRadarLocation('oblivio', 'omnis_radar');
let omnisRadarTick = 0;
let omnisRadarPrevious;

ServerEvents.tick(event => {
    if (++omnisRadarTick % 20 !== 0) return;
    const server = event.server;
    const rows = [];
    for (const player of server.getPlayerList().getPlayers()) {
        const tags = player.getTags();
        const member = tags.contains('oblivio') || tags.contains('oblivio_member');
        const puppet = tags.contains('vesper_puppet_body') ? 'BODY' :
            tags.contains('vesper_puppet_active') ? 'PUPPET' : 'LIVE';
        rows.push([player.getGameProfile().getName(), player.uuid, player.level.dimension,
            Number(player.x).toFixed(1), Number(player.y).toFixed(1), Number(player.z).toFixed(1),
            member ? '1' : '0', puppet].join(','));
    }
    const payload = 'OMNIS1|' + rows.join(';');
    if (payload === omnisRadarPrevious && omnisRadarTick % 200 !== 0) return;
    const storage = server.getCommandStorage();
    const data = storage.get(omnisRadarKey);
    data.putString('snapshot', String(Date.now()) + '|' + payload);
    storage.set(omnisRadarKey, data);
    omnisRadarPrevious = payload;
});
