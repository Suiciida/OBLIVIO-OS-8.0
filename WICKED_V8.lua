local menu = {
[==[{"text":"══ WICKED | COMUNICAÇÃO ══","color":"dark_red","bold":true}]==],
[==[[{"text":" [Mais próximo] ","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_scope set 1"}},{"text":" [25 blocos] ","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_scope set 2"}},{"text":" [50 blocos] ","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_scope set 3"}},{"text":" [Marcado] ","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_scope set 4"}}]]==],
[==[[{"text":" [ACTIONBAR] QUER BRINCAR UM POUCO?","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 1"}}]]==],
[==[[{"text":" [ACTIONBAR] Por que tão sério?","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 2"}}]]==],
[==[[{"text":" [ACTIONBAR] Você ouviu isso?","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 3"}}]]==],
[==[[{"text":" [ACTIONBAR] Não olhe para trás.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 4"}}]]==],
[==[[{"text":" [ACTIONBAR] Eu ainda estou aqui.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 5"}}]]==],
[==[[{"text":" [ACTIONBAR] AHAHAHAHAHAHAHA","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 6"}}]]==],
[==[[{"text":" [ACTIONBAR] SORRIA.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 7"}}]]==],
[==[[{"text":" [RECRUTAMENTO] JUNTE-SE À OBLIVIO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 11"}}]]==],
[==[[{"text":" [RECRUTAMENTO] ACEITE A OBLIVIO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 12"}}]]==],
[==[[{"text":" [RECRUTAMENTO] A OBLIVIO É A SALVAÇÃO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 13"}}]]==],
[==[[{"text":" [RECRUTAMENTO] VENHA PARA A OBLIVIO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 14"}}]]==],
[==[[{"text":" [RECRUTAMENTO] VOCÊ TEM UMA ESCOLHA.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 15"}}]]==],
[==[[{"text":" [RECRUTAMENTO] FAÇA PARTE DA PERFEIÇÃO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 16"}}]]==],
[==[[{"text":" [RECRUTAMENTO] ENTRE PARA A OBLIVIO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 17"}}]]==],
[==[[{"text":" [IMERSIVO] TEM ALGUÉM ATRÁS DE VOCÊ.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 21"}}]]==],
[==[[{"text":" [IMERSIVO] VOCÊ NÃO ESTÁ SOZINHO.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 22"}}]]==],
[==[[{"text":" [IMERSIVO] SORRIA.","color":"red","clickEvent":{"action":"run_command","value":"/trigger wicked_send set 23"}}]]==],
}
local messages = {
[21]={[==[execute as @a[tag=wk_v3_recipient] run immersivemessages sendcustom @s {shake:1b,bold:1b,color:"#990000",size:1.2f} 2 TEM ALGUÉM ATRÁS DE VOCÊ.]==]},
[22]={[==[execute as @a[tag=wk_v3_recipient] run immersivemessages sendcustom @s {shake:1b,bold:1b,color:"#990000",size:1.2f} 2 VOCÊ NÃO ESTÁ SOZINHO.]==]},
[23]={[==[execute as @a[tag=wk_v3_recipient] run immersivemessages sendcustom @s {shake:1b,bold:1b,color:"#990000",size:1.2f} 2 SORRIA.]==]},

[1]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"QUER BRINCAR UM POUCO?","color":"dark_red","italic":true,"bold":true}]==]},
[2]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"Por que tão sério?","color":"dark_red","italic":true,"bold":true}]==]},
[3]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"Você ouviu isso?","color":"dark_red","italic":true,"bold":true}]==]},
[4]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"Não olhe para trás.","color":"dark_red","italic":true,"bold":true}]==]},
[5]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"Eu ainda estou aqui.","color":"dark_red","italic":true,"bold":true}]==]},
[6]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"AHAHAHAHAHAHAHA","color":"dark_red","italic":true,"bold":true}]==]},
[7]={[==[title @a[tag=wk_v3_recipient] actionbar {"text":"SORRIA.","color":"dark_red","italic":true,"bold":true}]==]},
[11]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Ainda há tempo.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"JUNTE-SE À OBLIVIO.","color":"dark_red","bold":true}]==]},
[12]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Abandone sua humanidade.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"ACEITE A OBLIVIO.","color":"dark_red","bold":true}]==]},
[13]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Por que você ainda resiste?","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"A OBLIVIO É A SALVAÇÃO.","color":"dark_red","bold":true}]==]},
[14]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Nós podemos tornar você perfeito.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"VENHA PARA A OBLIVIO.","color":"dark_red","bold":true}]==]},
[15]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"A OBLIVIO ou o esquecimento.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"VOCÊ TEM UMA ESCOLHA.","color":"dark_red","bold":true}]==]},
[16]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Sua humanidade é uma fraqueza.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"FAÇA PARTE DA PERFEIÇÃO.","color":"dark_red","bold":true}]==]},
[17]={[==[title @a[tag=wk_v3_recipient] times 5 30 10]==],[==[title @a[tag=wk_v3_recipient] subtitle {"text":"Não me faça pedir novamente.","color":"gray","italic":true}]==],[==[title @a[tag=wk_v3_recipient] title {"text":"ENTRE PARA A OBLIVIO.","color":"dark_red","bold":true}]==]},
}
-- CC:Tweaked Command Computer / Minecraft 1.20.1
assert(commands, 'Use um Command Computer')
local file='wicked_v8_state'
local state={jobs={},hit={},active=false}
if fs.exists(file) then local f=fs.open(file,'r'); local s=textutils.unserialize(f.readAll()); f.close(); if type(s)=='table' then state=s end end
state.registry=state.registry or {}; state.inhibited=state.inhibited or {}; state.hit=state.hit or {}; state.jobs=state.jobs or {}
local online={}
local function save() local f=fs.open(file,'w'); f.write(textutils.serialize(state)); f.close() end
local function cmd(s) local ok,out,n=commands.exec(s); return ok,out or {},n end
local function exists(s) return cmd('execute if entity '..s) end
local function score(n,o)
 local ok,out=cmd('scoreboard players get '..n..' '..o)
 if not ok then return 0 end
 local str=table.concat(out,' ')
 -- O texto do Minecraft termina frequentemente em [objective], nao no numero.
 local value=str:match('has%s+(-?%d+)') or str:match('tem%s+(-?%d+)')
 if not value then value=str:match('(-?%d+)%s*%[') end
 return tonumber(value) or 0
end
local function json(t) return textutils.serializeJSON(t) end
local function say(n,t,c) cmd('tellraw '..n..' '..json({text=t,color=c or 'red'})) end
local function valid(n) return n and #n<=16 and n:match('^[%w_]+$') end
local function names(sel) local ok,out=cmd('list'); local result={}; if not ok then return result end; local str=table.concat(out,' '):match(':%s*(.*)$') or ''; for n in str:gmatch('[%w_]+') do if valid(n) then result[#result+1]=n end end; return result end
local function uuid(n) local ok,out=cmd('data get entity '..n..' UUID'); return ok and table.concat(out,' '):match('%[I;[^%]]+%]') end
local function refresh()
 online={}; local changed=false
 for _,n in ipairs(names()) do
  local k=uuid(n)
  if k then online[n]=k; local r=state.registry[k]; if not r then r={name=n,immune=false}; state.registry[k]=r; changed=true elseif r.name~=n then r.name=n; changed=true end end
 end
 if changed then save() end
end
local function immune(n) local r=state.registry[online[n] or '']; return r and r.immune end
local function inhibited(n)
 -- Minecraft 1.20.1: a lista ActiveEffects usa entradas com Id.
 -- A verificacao por NBT evita confundir texto com outros efeitos.
 if cmd('execute if data entity '..n..' ActiveEffects[{Id:"synthmod:inibicao"}]') then return true end
 local ok,out=cmd('data get entity '..n..' ActiveEffects')
 return ok and table.concat(out,' '):find('synthmod:inibicao',1,true)~=nil
end
local function now() return os.epoch('utc')/1000 end
for _,o in ipairs({'wicked_menu','wicked_send','wicked_scope'}) do cmd('scoreboard objectives add '..o..' trigger') end
cmd('scoreboard objectives add wk_scope dummy'); cmd('scoreboard objectives add wk_mode dummy')
local ok=cmd('scoreboard players get #mode wk_mode'); if not ok then cmd('scoreboard players set #mode wk_mode 2') end
local function manual()
 for _,n in ipairs({'OBLV23','KORPS23'}) do
  if exists('@a[name='..n..']') then
   for _,o in ipairs({'wicked_menu','wicked_send','wicked_scope'}) do cmd('scoreboard players enable '..n..' '..o) end
   if score(n,'wicked_menu')>0 then for _,m in ipairs(menu) do cmd('tellraw '..n..' '..m) end; cmd('scoreboard players set '..n..' wicked_menu 0') end
   local scope=score(n,'wicked_scope'); if scope>=1 and scope<=4 then cmd('scoreboard players set '..n..' wk_scope '..(scope-1)) end
   if scope~=0 then cmd('scoreboard players set '..n..' wicked_scope 0') end
   local id=score(n,'wicked_send'); if id~=0 then
    local sc=score(n,'wk_scope'); local target=({'@a[name=!'..n..',distance=..25,sort=nearest,limit=1]','@a[name=!'..n..',distance=..25]','@a[name=!'..n..',distance=..50]','@a[tag=wk_manual_target]'})[sc+1]
    cmd('tag @a[tag=wk_v3_recipient] remove wk_v3_recipient'); if target and messages[id] then cmd('execute at '..n..' run tag '..target..' add wk_v3_recipient'); for player in pairs(online) do if immune(player) then cmd("tag "..player.." remove wk_v3_recipient") end end; local sent=false; for _,m in ipairs(messages[id]) do if cmd(m) then sent=true end end; say(n,sent and 'WICKED: comando enviado.' or 'WICKED: sem destinatario ou erro.',sent and 'green' or 'red') end
    cmd('tag @a[tag=wk_v3_recipient] remove wk_v3_recipient'); cmd('scoreboard players set '..n..' wicked_send 0')
   end
  end
 end
end
local victims={}; local laugh=nil; local phase=0
local sounds={'minecraft:ambient.cave','minecraft:entity.warden.heartbeat','minecraft:block.stone.step','minecraft:entity.witch.ambient','malum:arcane_whispers','born_in_chaos_v1:clown_step','cataclysm:revenant_breath','sons_of_sins:the_curse_ambient','minecraft:entity.witch.celebrate'}
local function effect(n,e,d,a) return cmd('effect give '..n..' '..e..' '..d..' '..a..' true') end
local function stopSurge()
 if state.surge then
  local r=state.registry[state.surge.key]; if r and online[r.name] then cmd('effect clear '..r.name..' synthmod:surto') end
  state.surge=nil; state.cooldown=now()+30; save()
 end
end
local function aura()
 local active=exists('@a[name=OBLV23,tag=wicked]'); local mode=score('#mode','wk_mode')
 if active~=state.active then stopSurge(); state.active=active; state.hit={}; state.inhibited={}; victims={}; phase=0; save() end
 if not active or mode==0 then stopSurge(); victims={}; laugh=nil; return end
 if state.surge and now()>=state.surge.untilTime then stopSurge() end
 for n,k in pairs(online) do if not state.inhibited[k] and inhibited(n) then
   state.inhibited[k]=true
   victims[n]=nil
   if state.surge and state.surge.key==k then stopSurge() end
   save()
  end end
 if mode==3 then laugh=laugh or now(); if now()-laugh>=30 then cmd('scoreboard players set #mode wk_mode 2'); mode=2; laugh=nil end else laugh=nil end
 phase=(phase+1)%60; local quiet=phase>=50 and phase<55
 local eligible='tag=!wicked,tag=!wicked_immune,gamemode=!creative,gamemode=!spectator,name=!OBLV23'
 for n,key in pairs(online) do
  local v=victims[n]; local zone=nil
  for i,r in ipairs({5,10,15,20}) do if cmd('execute at OBLV23 if entity @a[name='..n..','..eligible..',distance=..'..r..']') then zone=i; break end end
  if zone and not immune(n) and n~="KORPS23" and not state.inhibited[key] then
   v=v or {exp=0,away=0,audio=now()+8,hallu=now()+20,pulse=now()+5}; victims[n]=v; v.away=0
   v.exp=math.min(1,v.exp+({1/75,1/100,1/150,1/180})[zone]*(mode==3 and 1.25 or 1))
   local t=v.exp; local level=t>=1 and 4 or t>=0.6 and 3 or t>=0.3 and 2 or t>=0.12 and 1 or 0
   if level>0 and zone<=3 and not quiet and now()>=v.audio then cmd('execute at '..n..' rotated ~ 0 run playsound '..sounds[math.random(#sounds)]..' master '..n..' ^ ^1 ^-2 0.45 0.8'); v.audio=now()+math.random(8,25) end
   if level>=2 and not quiet and now()>=v.hallu then cmd('execute at '..n..' rotated ~ 0 run particle minecraft:large_smoke ^1 ^1 ^2 0.12 0.3 0.12 0.005 3 force '..n); effect(n,'minecraft:darkness',3,0); v.hallu=now()+math.random(20,45) end
   if level>=2 and now()>=v.pulse then
    effect(n,'synthmod:paranoia',4,math.min(1,level-2)); if mode>=2 and zone<=2 and level>=3 then effect(n,'minecraft:weakness',4,0); effect(n,'irons_spellbooks:blight',3,0) end
    if mode>=2 and zone==1 and level>=4 then local es={'minecraft:slowness','minecraft:nausea','malum:silenced'}; effect(n,es[math.random(3)],3,0) end
    if mode>=2 and zone<=2 and level>=4 then if key and not state.hit[key] and not state.inhibited[key] and not state.surge and now()>=(state.cooldown or 0) and not inhibited(n) and effect(n,'synthmod:surto',3,0) then state.hit[key]=true; state.surge={key=key,untilTime=now()+3}; save() end end
    v.pulse=now()+math.random(10,18)
   end
  elseif v then v.away=v.away+1; if v.away>=5 then v.exp=math.max(0,v.exp-1/60) end; if v.exp==0 then victims[n]=nil end end
 end
end
local function send(n,j,msg) local payload=json({text=msg,color=j.color or 'dark_red'}); local ok=false; if j.channel=='chat' or j.channel=='both' then ok=cmd('tellraw '..n..' '..payload) or ok end; if j.channel=='actionbar' or j.channel=='both' then ok=cmd('title '..n..' actionbar '..payload) or ok end; return ok end
local function jobs() for n,j in pairs(state.jobs) do if not immune(n) and j.active and #j.texts>0 and now()>=(j.next or 0) and exists('@a[name='..n..']') then local i=j.index or 1; if send(n,j,j.texts[i]) then j.index=i%#j.texts+1; j.next=now()+math.random(j.min,j.max); save() else j.next=now()+30 end end end end
local function worker() local nextScan=0; while true do if now()>=nextScan then refresh(); nextScan=now()+5 end; manual(); aura(); jobs(); sleep(1) end end
local function ask(s) write(s..': '); return read() end
local function ui() while true do term.clear(); term.setCursorPos(1,1); print('WICKED V8 // OBLIVIO'); print('1 Configurar interferencia\n2 Pausar/ativar jogador\n3 Enviar agora\n4 Listar\n5 Pausar todas\n6 Modo aura (0-3)\n7 Reiniciar surtos\n8 Remover jogador\n9 Registro de imunidade'); local k=read(); if k=='1' then local n=ask('Nick'); if valid(n) then local j={texts={},active=false,index=1}; local c=ask('Canal chat/actionbar/both'); j.channel=(c=='chat' or c=='both') and c or 'actionbar'; j.min=math.max(8,math.floor(tonumber(ask('Intervalo minimo')) or 30)); j.max=math.max(j.min,math.floor(tonumber(ask('Intervalo maximo')) or 90)); j.color=ask('Cor Minecraft (dark_red)'); if j.color=='' then j.color='dark_red' end; print('Digite textos; linha vazia termina'); while true do local t=read(); if t=='' then break end; j.texts[#j.texts+1]=t end; if #j.texts>0 then state.jobs[n]=j; save() end end
 elseif k=='2' or k=='3' or k=='8' then local n=ask('Nick'); local j=state.jobs[n]; if j then if k=='2' then j.active=not j.active; j.next=now()+j.min elseif k=='3' then send(n,j,ask('Mensagem')) else state.jobs[n]=nil end; save() end
 elseif k=='4' then for n,j in pairs(state.jobs) do print(n..' '..(j.active and 'ON' or 'OFF')..' '..#j.texts) end; read()
 elseif k=='5' then for _,j in pairs(state.jobs) do j.active=false end; save()
 elseif k=='6' then local m=tonumber(ask('Modo')); if m and m>=0 and m<=3 and m%1==0 then cmd('scoreboard players set #mode wk_mode '..m) end
 elseif k=='7' then stopSurge(); state.hit={}; state.inhibited={}; save()
 elseif k=='9' then
  local rows={}; for key,r in pairs(state.registry) do rows[#rows+1]={key=key,r=r} end
  table.sort(rows,function(a,b) local x,y=online[a.r.name]~=nil,online[b.r.name]~=nil; if x~=y then return x end; return a.r.name<b.r.name end)
  for i,x in ipairs(rows) do print(i..' '..x.r.name..' '..(x.r.immune and 'IMUNE' or state.inhibited[x.key] and 'INIBIDO' or state.hit[x.key] and 'AFETADO' or 'ELEGIVEL')) end
  local i=tonumber(ask('Numero para alternar imunidade (0 voltar)')); local x=rows[i or 0]; if x then x.r.immune=not x.r.immune; victims[x.r.name]=nil; if x.r.immune and state.surge and state.surge.key==x.key then stopSurge() end; save() end
 end end end
parallel.waitForAny(worker,ui)
