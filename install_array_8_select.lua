-- OBLIVIO 8.0 core integration pre-release
local files={}
files['oblivio_array/oblivio8/secure.lua']=[========[
-- OBLIVIO 3.0: SHA-256 salted, iterated password verifier.
-- Passwords are not stored; records themselves are NOT encrypted at rest.
local S={}
local b=bit32
local band,bor,bxor,bnot,rshift,lshift,rrotate=b.band,b.bor,b.bxor,b.bnot,b.rshift,b.lshift,b.rrotate
local K={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
local function add(...) local n=0 for i=1,select('#',...) do n=(n+select(i,...))%4294967296 end return n end
function S.sha256(msg)
  msg=tostring(msg or '')
  local bytes={msg:byte(1,#msg)};local bitlen=#bytes*8
  bytes[#bytes+1]=128
  while (#bytes%64)~=56 do bytes[#bytes+1]=0 end
  local high=math.floor(bitlen/4294967296);local low=bitlen%4294967296
  for _,v in ipairs({high,low}) do for j=3,0,-1 do bytes[#bytes+1]=band(rshift(v,j*8),255) end end
  local H={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
  for pos=1,#bytes,64 do
    local w={}
    for i=0,15 do local j=pos+i*4;w[i]=add(lshift(bytes[j],24),lshift(bytes[j+1],16),lshift(bytes[j+2],8),bytes[j+3]) end
    for i=16,63 do
      local x=w[i-15];local y=w[i-2]
      local s0=bxor(rrotate(x,7),rrotate(x,18),rshift(x,3))
      local s1=bxor(rrotate(y,17),rrotate(y,19),rshift(y,10))
      w[i]=add(w[i-16],s0,w[i-7],s1)
    end
    local a,c,d,e,f,g,h,j=H[1],H[2],H[3],H[4],H[5],H[6],H[7],H[8]
    for i=0,63 do
      local s1=bxor(rrotate(f,6),rrotate(f,11),rrotate(f,25))
      local ch=bxor(band(f,g),band(bnot(f),h))
      local t1=add(j,s1,ch,K[i+1],w[i])
      local s0=bxor(rrotate(a,2),rrotate(a,13),rrotate(a,22))
      local maj=bxor(band(a,c),band(a,d),band(c,d))
      local t2=add(s0,maj)
      a,c,d,e,f,g,h,j=add(t1,t2),a,c,d,add(e,t1),f,g,h
    end
    for i,v in ipairs({a,c,d,e,f,g,h,j}) do H[i]=add(H[i],v) end
  end
  local res={} for i=1,8 do res[i]=string.format('%08x',H[i]) end
  return table.concat(res)
end
local path='data/security/vault.dat'
local function readConfig()
  if not fs.exists(path) then return nil end
  local f=fs.open(path,'r');if not f then return nil end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if ok and type(t)=='table' and t.salt and t.hash and t.rounds then return t end
  return nil
end
local function digest(password,salt,rounds)
  local value=S.sha256(salt..':'..password)
  for i=2,rounds do value=S.sha256(value..':'..salt) end
  return value
end
local function equal(a,c)
  if type(a)~='string' or type(c)~='string' then return false end
  local x=bxor(#a,#c)
  for i=1,math.max(#a,#c) do x=bor(x,bxor(a:byte(i) or 0,c:byte(i) or 0)) end
  return x==0
end
function S.configured() return readConfig()~=nil end
function S.challengeInfo()
  local v=readConfig()
  if not v then return nil end
  return {salt=v.salt,rounds=v.rounds}
end
function S.verifyChallenge(proof,nonce)
  local v=readConfig()
  if not v or type(proof)~='string' or type(nonce)~='string' then return false end
  return equal(proof,S.sha256(v.hash..':'..nonce))
end
function S.proof(password,salt,rounds,nonce)
  rounds=tonumber(rounds)
  if type(salt)~='string' or type(nonce)~='string' or not rounds or rounds<1 or rounds>100000 then return nil end
  return S.sha256(digest(password,salt,rounds)..':'..nonce)
end
function S.setup(password)
  if S.configured() then return false,'Already configured' end
  if type(password)~='string' or #password<8 then return false,'Use at least 8 characters' end
  fs.makeDir('data/security')
  local salt=S.sha256(tostring(os.epoch('utc'))..':'..tostring(os.getComputerID())..':'..tostring(math.random())..':'..tostring(os.clock()))
  local rounds=1200
  local f=fs.open(path,'w');if not f then return false,'Cannot write vault' end
  f.write(textutils.serialize({version=1,algo='SHA256-ITERATED',salt=salt,rounds=rounds,hash=digest(password,salt,rounds)}));f.close()
  return true
end
function S.verify(password)
  local v=readConfig();if not v then return false end
  return equal(v.hash,digest(password,v.salt,v.rounds))
end
function S.change(old,new)
  if not S.verify(old) then return false,'Invalid old password' end
  if #new<8 then return false,'Use at least 8 characters' end
  local v=readConfig();v.hash=digest(new,v.salt,v.rounds)
  local f=fs.open(path,'w');if not f then return false,'Cannot write vault' end
  f.write(textutils.serialize(v));f.close();return true
end
return S
]========]
files['oblivio_array/oblivio8/legacy_installer.lua']=[========[
-- OBLIVIO OS 7.3 FULL / ENDER ALARM GRID AND REMOTE MOTION
-- Verified personnel chooseRank, UI, secondary monitor; Command Terminal and DATA CORE.
-- Does not delete user data, config, backups, vault, or existing startup.
local files={}
files['lib/distributed_alarm.lua']=[====[-- OBLIVIO 7.2 / AUDIO CONTROL CENTER
local A={}
local configPath='data/system/audio_settings.dat'
local default={
 [3]={kind='sound',id='minecraft:block.note_block.pling',volume=0.65,pitch=1.1,interval=12},
 [4]={kind='sound',id='minecraft:block.note_block.bell',volume=0.85,pitch=0.8,interval=7},
 [5]={kind='sound',id='minecraft:block.bell.use',volume=1,pitch=0.6,interval=4},
 [6]={kind='sound',id='minecraft:block.note_block.bass',volume=1,pitch=0.45,interval=2.5},
 sensor={kind='note',id='bell',volume=2,pitch=12,interval=0},
 voice={kind='audio',id='audio/wicked_voice.dfpwm',volume=1,pitch=1,interval=0},
}
local known={
 'minecraft:block.note_block.bass','minecraft:block.note_block.bell','minecraft:block.note_block.pling',
 'minecraft:block.note_block.hat','minecraft:block.note_block.snare','minecraft:block.note_block.bit',
 'minecraft:block.note_block.chime','minecraft:block.note_block.didgeridoo','minecraft:block.note_block.iron_xylophone',
 'minecraft:block.note_block.flute','minecraft:block.note_block.guitar','minecraft:block.note_block.xylophone',
 'minecraft:block.bell.use','minecraft:block.anvil.land','minecraft:block.beacon.activate',
 'minecraft:block.beacon.deactivate','minecraft:block.respawn_anchor.charge',
 'minecraft:entity.generic.explode','minecraft:entity.warden.sonic_boom',
 'minecraft:entity.warden.heartbeat','minecraft:entity.elder_guardian.curse',
 'minecraft:entity.lightning_bolt.thunder','minecraft:block.end_portal.spawn',
 'minecraft:entity.ender_dragon.growl','minecraft:entity.wither.spawn'
}
local last={}
local function speakers()
 local out={}
 if not peripheral or not peripheral.getNames then return out end
 for _,name in ipairs(peripheral.getNames()) do
  if peripheral.hasType(name,'speaker') then
   local ok,device=pcall(peripheral.wrap,name)
   if ok and device then out[#out+1]={name=name,device=device} end
  end
 end
 return out
end
function A.count() return #speakers() end
local function copy(x)
 local t={};for k,v in pairs(x) do t[k]=type(v)=='table' and copy(v) or v end;return t
end
local function settings()
 local t=copy(default)
 if fs.exists(configPath) then
  local f=fs.open(configPath,'r')
  if f then
   local raw=f.readAll();f.close()
   local ok,stored=pcall(textutils.unserialize,raw)
   if ok and type(stored)=='table' then
    for k,v in pairs(stored) do if t[k] and type(v)=='table' then
     for field,val in pairs(v) do t[k][field]=val end
    end end
   end
  end
 end
 return t
end
local function save(t)
 if not fs.exists('data/system') then fs.makeDir('data/system') end
 local f=fs.open(configPath,'w');if not f then return false end
 f.write(textutils.serialize(t));f.close();return true
end
function A.get(key) return settings()[key] end
function A.set(key,profile)
 local t=settings();if not t[key] then return false end
 t[key]=profile;return save(t)
end
function A.reset() if fs.exists(configPath) then fs.delete(configPath) end end
function A.catalog() return known end
local function playAudioFile(sp,path,volume)
 if not fs.exists(path) or fs.isDir(path) then return false end
 local f=fs.open(path,'rb');if not f then return false end
 local ok,err=pcall(function()
  local dfpwm=require('cc.audio.dfpwm')
  local decoder=dfpwm.make_decoder()
  while true do
   local chunk=f.read(16*1024)
   if not chunk then break end
   local audio=decoder(chunk)
   while not sp.playAudio(audio,volume) do os.pullEvent('speaker_audio_empty') end
  end
 end)
 f.close();return ok,err
end
function A.play(key,force)
 local p=type(key)=='table' and key or A.get(key)
 if not p then return 0 end
 local n=0
 for _,item in ipairs(speakers()) do
  local sp=item.device
  if p.kind=='audio' then
   local ok=playAudioFile(sp,tostring(p.id or ''),math.max(0,math.min(3,tonumber(p.volume) or 1)))
   if ok then n=n+1 end
  elseif p.kind=='note' then
   local ok,result=pcall(sp.playNote,tostring(p.id or 'bell'),math.max(0,math.min(3,tonumber(p.volume) or 2)),tonumber(p.pitch) or 12)
   if ok and result~=false then n=n+1 end
  else
   local ok,result=pcall(sp.playSound,tostring(p.id or ''),math.max(0,math.min(10,tonumber(p.volume) or 1)),tonumber(p.pitch) or 1)
   if ok and result~=false then n=n+1 end
  end
 end
 if p.kind~='audio' then
  local ok,grid=pcall(dofile,'lib/ender_alarm_grid.lua')
  if ok and grid then pcall(grid.broadcast,p,type(key)=='table' and 'CUSTOM' or key) end
 end
 return n
end
function A.broadcast(level,force)
 local n=tonumber(level) or 1
 local p=A.get(n);if not p then return 0 end
 local now=os.clock();local interval=tonumber(p.interval) or 5
 if not force and now-(last[n] or -100)<interval then return 0 end
 last[n]=now
 return A.play(p,true)
end
function A.sensor() return A.play('sensor',true) end
function A.menu(UI)
 local function message(t)
  UI.block({{text=t}},'AUDIO CONTROL CENTER')
 end
 local function ask(label,current)
  UI.header('AUDIO CONTROL / '..label)
  term.setCursorPos(1,6);term.setTextColor(colors.lightGray);write(label..': ')
  term.setTextColor(colors.white)
  local v=read(nil,nil,nil,tostring(current or ''))
  if not v or v=='' then return current end
  return v
 end
 local function edit(key,label)
  while true do
   local p=A.get(key)
   local choices={
    'SOURCE: '..tostring(p.kind),
    'SOUND ID / AUDIO PATH: '..tostring(p.id):sub(1,34),
    'VOLUME / RANGE: '..tostring(p.volume)..' / '..(p.kind=='sound' and '10' or '3'),
    'PITCH: '..tostring(p.pitch),
    'INTERVAL: '..tostring(p.interval)..'s',
    'BROWSE VANILLA SOUNDS',
    'TEST ON ALL SPEAKERS',
    'RETURN'
   }
   local n=UI.menu('AUDIO / '..label,choices)
   if not n or n==8 then return end
   if n==1 then
    local k=UI.menu('AUDIO SOURCE',{'MINECRAFT / MOD SOUND ID','DFPWM AUDIO FILE','NOTE BLOCK','RETURN'})
    if k and k<=3 then
     p.kind=({'sound','audio','note'})[k]
     p.volume=math.min(tonumber(p.volume) or 1,p.kind=='sound' and 10 or 3)
    end
   elseif n==2 then p.id=ask('ID OR PATH',p.id)
   elseif n==3 then
    local limit=p.kind=='sound' and 10 or 3
    p.volume=math.max(0,math.min(limit,tonumber(ask('VOLUME / RANGE 0-'..limit,p.volume)) or p.volume))
   elseif n==4 then p.pitch=math.max(0.1,math.min(24,tonumber(ask('PITCH',p.pitch)) or p.pitch))
   elseif n==5 then p.interval=math.max(0.5,tonumber(ask('SECONDS',p.interval)) or p.interval)
   elseif n==6 then
    local list={};for _,v in ipairs(known) do list[#list+1]=v end
    list[#list+1]='RETURN'
    local choice=UI.menu('MINECRAFT SOUND CATALOG',list)
    if choice and choice<=#known then p.kind='sound';p.id=known[choice] end
   elseif n==7 then
    local count=A.play(p,true)
    message('PLAYBACK REQUEST SENT TO '..count..' / '..A.count()..' SPEAKERS')
   end
   if n~=7 then A.set(key,p) end
  end
 end
 while true do
  local n=UI.menu('AUDIO CONTROL CENTER / '..A.count()..' SPEAKERS',{
   'DEFCON 3 / ELEVATED ALERT','DEFCON 4 / SEVERE ALERT',
   'DEFCON 5 / BLACK SEAL','DEFCON 6 / WICKED RISES',
   'SENSOR / INTRUSION ALERT','ROBOTIC VOICE / AUDIO FILE',
   'TEST ALL SPEAKERS','RESTORE DEFAULTS','RETURN'
  })
  if not n or n==9 then return end
  local keys={3,4,5,6,'sensor','voice'}
  if n<=6 then edit(keys[n],({'DEFCON 3','DEFCON 4','DEFCON 5','DEFCON 6','SENSOR','VOICE'})[n])
  elseif n==7 then message('PLAYED ON '..A.play(3,true)..' / '..A.count()..' SPEAKERS')
  elseif n==8 then
   if UI.confirm('RESTORE DEFAULT AUDIO SETTINGS?') then A.reset() end
  end
 end
end
return A
]====]
files['lib/ender_alarm_grid.lua']=[====[-- OBLIVIO 7.3 / ENDER ALARM GRID
local R={}
R.protocol='oblivio_alarm_grid_73'
local path='data/system/ender_alarm_grid.dat'
local function defaults() return {enabled=false,token='',motion=true,auto_defcon=true,cooldown=8} end
function R.get()
 local t=defaults()
 if fs.exists(path) then
  local f=fs.open(path,'r');if f then
   local ok,v=pcall(textutils.unserialize,f.readAll());f.close()
   if ok and type(v)=='table' then for k,x in pairs(v) do if t[k]~=nil then t[k]=x end end end
  end
 end
 return t
end
function R.save(t)
 if not fs.exists('data/system') then fs.makeDir('data/system') end
 local f=fs.open(path,'w');if not f then return false end
 f.write(textutils.serialize(t));f.close();return true
end
local function ready()
 local c=R.get()
 return c.enabled and type(c.token)=='string' and #c.token>=12,c
end
function R.broadcast(profile,key)
 local ok,c=ready();if not ok then return false end
 local message={action='PLAY',key=key,kind=profile.kind,id=profile.id,volume=profile.volume,pitch=profile.pitch,token=c.token,stamp=os.epoch('utc'),origin=os.getComputerID()}
 local success=pcall(rednet.broadcast,message,R.protocol)
 return success
end
function R.menu(UI)
 local function ask(label,current)
  UI.header('ENDER GRID / '..label)
  term.setCursorPos(2,6);write(label..': ')
  local v=read(nil,nil,nil,tostring(current or ''))
  return v~='' and v or current
 end
 while true do
  local c=R.get()
  local opts={
   'GRID: '..(c.enabled and 'ENABLED' or 'DISABLED'),
   'PAIRING KEY: '..(#c.token>=12 and 'CONFIGURED' or 'MISSING'),
   'REMOTE MOTION: '..(c.motion and 'ON' or 'OFF'),
   'AUTO DEFCON 3: '..(c.auto_defcon and 'ON' or 'OFF'),
   'MOTION COOLDOWN: '..tostring(c.cooldown)..'s',
   'TEST REMOTE SPEAKERS (DEFCON 3)',
   'RETURN'
  }
  local n=UI.menu('ENDER ALARM GRID',opts)
  if not n or n==7 then return end
  if n==1 then c.enabled=not c.enabled
  elseif n==2 then c.token=tostring(ask('PAIRING KEY (12+ CHARS)',c.token))
  elseif n==3 then c.motion=not c.motion
  elseif n==4 then c.auto_defcon=not c.auto_defcon
  elseif n==5 then c.cooldown=math.max(2,math.min(120,tonumber(ask('COOLDOWN SECONDS',c.cooldown)) or c.cooldown))
  elseif n==6 then
   local p=dofile('lib/distributed_alarm.lua').get(3)
   local sent=R.broadcast(p,3)
   UI.block({{text=sent and 'BROADCAST SENT; REMOTE RECEIPT NOT VERIFIED' or 'ENABLE GRID AND CONFIGURE PAIRING KEY'}},'ENDER GRID TEST')
  end
  if n~=6 then R.save(c) end
 end
end
return R
]====]
files['central.lua']=[====[-- OBLIVIO OS 6.4 FULL / CENTRAL COMMAND
local UI = dofile("lib/ui.lua")
local Net = dofile("lib/net.lua")
local Log = dofile("lib/log.lua")
local Data = dofile("lib/data.lua")
local Control = dofile("lib/control.lua")
local Peripherals = dofile("lib/peripherals.lua")
local Personnel = dofile("lib/personnel.lua")
local Intelligence = dofile("lib/intelligence.lua")
local Alert = dofile("lib/alert.lua")
local Access = dofile("lib/access.lua")
local Links = dofile("lib/links.lua")
local Report = dofile("lib/report.lua")
local Secure = dofile("lib/secure.lua")
local cfg = dofile("config.lua")
local PocketServer = dofile("lib/pocket_server.lua")

math.randomseed(os.epoch("utc"))
Data.init()
Log.setActor(nil)
local opened = Net.openAll()
local running = true
local authenticatedNodes = {}
local nodeNonces = {}
local bootClock = os.clock()
local session = { name = "NONE", level = 0 }
local DISPLAY_AUTH_FLAG='data/system/display_authenticated.flag'
local function setDisplayAuthorization(active)
    if active then
        if not fs.exists('data/system') then fs.makeDir('data/system') end
        local h=fs.open(DISPLAY_AUTH_FLAG,'w')
        if h then h.write('SESSION AUTHENTICATED');h.close() end
    elseif fs.exists(DISPLAY_AUTH_FLAG) then
        fs.delete(DISPLAY_AUTH_FLAG)
    end
end

-- Always require a fresh central login after starting this program.
setDisplayAuthorization(false)
if fs.exists('data/system/personnel_display.dat') then fs.delete('data/system/personnel_display.dat') end
if fs.exists('data/system/hostile_display.dat') then fs.delete('data/system/hostile_display.dat') end

-- Login-triggered WICKED lock is released only on a new boot.
-- This marker distinguishes an authentication lock from manually selected DEFCON 6.
local WICKED_REBOOT_MARKER = 'data/system/wicked_login_reboot.flag'
local function clearWickedOnBoot()
    -- A reboot is recorded by startup.lua, not by reopening central.lua.
    if fs.exists('data/system/wicked_reboot_complete.flag') then
        fs.delete('data/system/wicked_reboot_complete.flag')
        if fs.exists(WICKED_REBOOT_MARKER) then
            fs.delete(WICKED_REBOOT_MARKER)
            if Alert.get()==6 then Alert.change(1, 'SYSTEM REBOOT / WICKED LOGIN RESET') end
            Log.write('AUTH','WICKED RISES authentication lock cleared by reboot')
        end
    end
end
clearWickedOnBoot()
local Alarm=dofile('lib/distributed_alarm.lua')
local function wickedLockScreen()
    local speaker=nil
    local lastSound=-100
    local glyph={
      {'#   #',' # # ','  #  ',' # # ','#   #'},
      {'#####','#   #','#####','#   #','#   #'}
    }
    local function sound(now)
      if now-lastSound>2.5 then
        Alarm.broadcast(6,true)
        lastSound=now
      end
    end
    local begin=os.clock()
    while true do
        local w,h=term.getSize()
        local t=os.clock()-begin
        local frame=math.floor(t*5)
        sound(t)
        term.setBackgroundColor(colors.black);term.clear()
        local function at(y,msg,fg,bg)
            if y<1 or y>h then return end
            msg=tostring(msg)
            local x=math.max(1,math.floor((w-#msg)/2)+1)
            term.setCursorPos(x,y)
            term.setTextColor(fg or colors.red)
            term.setBackgroundColor(bg or colors.black)
            term.write(msg:sub(1,w))
        end
        term.setBackgroundColor(colors.red);term.setTextColor(colors.white)
        term.setCursorPos(1,1);term.write(string.rep(' ',w))
        at(1,'OBLIVIO // ANOMALY PROTOCOL',colors.white,colors.red)
        local mid=math.floor(h/2)
        if frame%11<7 then
            at(mid-5,'W I C K E D',colors.red)
            at(mid-3,'R I S E S',colors.red)
            at(mid-1,frame%2==0 and 'HA HA HAHA' or 'H A H A H A',colors.white)
            at(mid+1,'[  o     o  ]',colors.red)
            at(mid+2,'[   \\___/   ]',colors.red)
        else
            at(mid-4,'ERROR // SIGNAL LOST',colors.white,colors.red)
            at(mid-1,'DO YOU WANNA',colors.red)
            at(mid,'PLAY A GAME?',colors.white)
            at(mid+2,'HAHAHAHA',colors.red)
        end
        at(h-4,'CENTRAL CORE LOCKED',colors.orange)
        at(h-2,'REBOOT REQUIRED',colors.white)
        at(h-1,string.rep('-',math.min(w,math.max(1,frame%w+1))),colors.red)
        local timer=os.startTimer(0.2)
        while true do
            local e,id=os.pullEventRaw()
            if e=='timer' and id==timer then break end
        end
    end
end

local threatColors = { [0] = colors.lime, colors.green, colors.cyan, colors.yellow, colors.orange, colors.red }

---------------------------------------------------------------- helpers
local function note(text, color)
    UI.block({ { text = text, color = color or colors.lightGray } }, 'NOTICE')
end

local function isAuth(sender)
    local expires = authenticatedNodes[sender]
    if expires and os.clock() < expires then
        authenticatedNodes[sender] = os.clock() + 900
        return true
    end
    authenticatedNodes[sender] = nil
    return false
end

local function uptime()
    local s = math.floor(os.clock() - bootClock)
    return string.format("%02d:%02d:%02d", math.floor(s / 3600), math.floor(s / 60) % 60, s % 60)
end

local function ask(label, default, complete)
    term.setTextColor(colors.lightGray)
    write(label .. (default ~= nil and (' [' .. tostring(default) .. ']') or '') .. ': ')
    term.setTextColor(colors.white)
    local v = UI.fieldInput(default, complete)
    if v == nil then return default or '' end
    if v == '' and default ~= nil then return default end
    return v
end

-- TAB completion: built-in presets plus values already used in that field.
local function completer(kind, key, presets)
    local values, seen = {}, {}
    local function add(v)
        if type(v) ~= 'string' or v == '' then return end
        local n = v:lower()
        if not seen[n] then seen[n] = true; values[#values + 1] = v end
    end
    for _, v in ipairs(presets or {}) do add(v) end
    local common = {
      department = {'SPECIAL OPERATIONS','BLACK OPS','HUNTER DIVISION','EXECUTION DIVISION','SEARCH & TERMINATION','SHADOW OPERATIONS','TACTICAL ENFORCEMENT','COMBAT OPERATIONS','TACTICAL RESPONSE','RECONNAISSANCE','INTELLIGENCE','COUNTERINTELLIGENCE','INFILTRATION','SURVEILLANCE','SECURITY','FACILITY SECURITY','CONTAINMENT','DETENTION','INTERROGATION','CAPTURE & RECOVERY','TARGET ACQUISITION','SEARCH & RESCUE','EXTRACTION','COMMAND','HIGH COMMAND','STRATEGIC OPERATIONS','SCIENCE','RESEARCH','EXPERIMENTAL DIVISION','ADVANCED RESEARCH','MAGIOLOGY','ARCANE RESEARCH','ANOMALOUS STUDIES','BIOENGINEERING','GENETICS','CYBERNETICS','ROBOTICS','ARTIFICIAL INTELLIGENCE','ENGINEERING','MECHANICAL ENGINEERING','SYSTEMS ENGINEERING','MAINTENANCE','LOGISTICS','SUPPLY','MEDICAL','FIELD MEDICINE','PSYCHOLOGICAL RESEARCH','FORENSICS','CHEMICAL RESEARCH','PHYSICS','ENERGY RESEARCH','ARCHIVES','DATA ANALYSIS','COMMUNICATIONS','DIPLOMACY','EXPLORATION','FIELD RESEARCH','TECHNOLOGY DEVELOPMENT','WEAPONS RESEARCH','RISK ASSESSMENT','INTERNAL AFFAIRS','PERSONNEL','ADMINISTRATION','TRAINING','REPLIKA DEVELOPMENT','REPLIKA OPERATIONS','KORPS INTELLIGENCE'},
      rank = {'EXECUTIONER','HUNTER','TRACKER','FIELD OPERATIVE','BLACK OPS AGENT','SPECIAL OPERATIONS OFFICER','TACTICAL COMMANDER','SQUAD LEADER','COMBAT SPECIALIST','RECON SPECIALIST','INFILTRATOR','INTELLIGENCE OFFICER','INTERROGATOR','DETENTION OFFICER','CAPTURE SPECIALIST','EXTRACTION SPECIALIST','ASSASSIN','COMMANDER','CO-COMMANDER','DIRECTOR','DEPARTMENT CHIEF','SCIENTIST','LEAD SCIENTIST','RESEARCHER','SENIOR RESEARCHER','MAGIOLOGIST','ARCANE ANALYST','BIOENGINEER','CYBERNETICS ENGINEER','MECHANICAL ENGINEER','ROBOTICS ENGINEER','TECHNICIAN','FIELD MEDIC','MEDICAL OFFICER','FORENSIC ANALYST','DATA ANALYST','SECURITY OFFICER','GUARD','REPLIKA HANDLER','REPLIKA OPERATOR','EXPLORER','NAVIGATOR','LOGISTICS OFFICER','SYSTEM ADMINISTRATOR','ARCHIVIST','RECRUIT'},
      status = {'ACTIVE','INACTIVE','MISSING','SUSPENDED','DECEASED','UNKNOWN','ON MISSION','ON LEAVE','UNDER INVESTIGATION','CLASSIFIED','DETACHED','REASSIGNED','IN TRAINING','INJURED','CAPTURED','RETIRED','AWAITING ORDERS'},
      clearance = {'1','2','3','4','5'},
      threat = {'0','1','2','3','4','5'},
      classification = {'PUBLIC','RESTRICTED','CONFIDENTIAL','SECRET','TOP SECRET'},
      alignment = {'ALLY','NEUTRAL','HOSTILE','UNKNOWN'},
      korps_branch = {'COMBATENTES','MAGIOLOGOS','EXPLORADORES','MAQUINARIOS'}
    }
    for _,v in ipairs(common[key] or {}) do add(v) end
    if kind then
        for _, r in ipairs(Data.list(kind)) do add(r[key]) end
    end
    return function(input)
        local out = {}
        local lower = input:lower()
        for _, v in ipairs(values) do
            if v:lower():sub(1, #lower) == lower and #v > #input then out[#out + 1] = v:sub(#input + 1) end
        end
        return out
    end
end

local function recordForm(title, fields, old, kind)

    local rec = {}
    if old then for k, v in pairs(old) do rec[k] = v end end
    for idx, f in ipairs(fields) do
        UI.header((old and 'EDIT ' or 'NEW ') .. title, string.format('FIELD %02d / %02d',idx,#fields))
        term.setCursorPos(3,7)
        term.setTextColor(colors.yellow)
        print(tostring(f[2]):sub(1,math.max(1,select(1,term.getSize())-5)))
        term.setCursorPos(3,9)
        term.setTextColor(colors.white)
        local value
        while true do
            value = UI.fieldInput(old and old[f[1]] or nil, completer(kind, f[1], f[3]))
            local n = tonumber(value)
            if f[1] == 'threat' and value ~= '' and (not n or n < 0 or n > 5 or n % 1 ~= 0) then
                term.setTextColor(colors.red); print('THREAT LEVEL MUST BE 0 TO 5')
            else break end
        end
        rec[f[1]] = value
    end
    return rec
end

local function genericView(r, title)
    local list = {}
    for k in pairs(r) do if k ~= 'name' then list[#list + 1] = k end end
    table.sort(list)
    local lines = { { text = tostring(r.name or r.codename or 'UNNAMED'), color = UI.accent() } }
    for _, k in ipairs(list) do
        local v = r[k]
        if type(v) == 'table' then v = textutils.serialize(v):gsub('%s+', ' ') end
        lines[#lines + 1] = { text = tostring(k):upper():gsub('_', ' ') .. ': ' .. tostring(v) }
    end
    UI.block(lines, title or 'FILE VIEWER')
end

---------------------------------------------------------------- authentication
local function authenticateLocal()
    if fs.exists(WICKED_REBOOT_MARKER) then wickedLockScreen() end
    for attempt = 1, 3 do
        UI.header("CENTRAL AUTHENTICATION", "ATTEMPT " .. attempt .. " / 3")
        term.setCursorPos(2, 7)
        term.setTextColor(colors.gray)
        term.write("ACCESS CODE: ")
        term.setTextColor(colors.white)
        local pin = read("*")
        if cfg.pin ~= nil and pin == tostring(cfg.pin) then
            session = { name = "ADMIN", level = 5 }
        else
            local op = Access.identify(pin)
            if op then session = op end
        end
        if session.level > 0 then
            Log.setActor(session.name)
            Log.write("AUTH", "Local login: " .. session.name .. " (L" .. session.level .. ")")
            setDisplayAuthorization(true)
            return true
        end
        Log.write("AUTH", "Local authentication failure (" .. attempt .. "/3)")
        term.setCursorPos(2, 9)
        term.setTextColor(colors.red)
        term.write("ACCESS DENIED")
        sleep(attempt)
    end
    setDisplayAuthorization(false)
    Log.write("AUTH", "Local authentication lockout: WICKED RISES triggered after 3 invalid codes")
    -- Escalate only after the third consecutive failed local login attempt.
    -- DEFCON 6 is persisted, so both external monitor processes display the anomaly.
    -- No file deletion, disk modification, or redstone action is performed here.
    local activated = Alert.change(6, 'AUTH SECURITY / 3 FAILED LOGINS')
    if not fs.exists('data/system') then fs.makeDir('data/system') end
    local marker=fs.open(WICKED_REBOOT_MARKER,'w')
    if marker then marker.write('AUTH LOCK / REBOOT REQUIRED');marker.close() end
    if not activated then Log.write('AUTH','WARNING: DEFCON 6 activation failed') end
    -- Stay in the locked interface until the CC:Tweaked computer is rebooted.
    -- External monitors continue their DEFCON 6 animation independently.
    wickedLockScreen()
    return false
end

---------------------------------------------------------------- system screens
local function status()
    local sensors = Control.readSensors(cfg.sensors or {})
    local outputs = Control.outputStatus(cfg.outputs or {})
    local _, info = Alert.info()
    local lines = {
        { text = 'CORE: ONLINE  |  UPTIME ' .. uptime(), color = colors.lime },
        { text = Alert.label(), color = info.color },
        { text = 'OPERATOR: ' .. session.name .. '  (L' .. session.level .. ' ' .. tostring(Access.levels[session.level]) .. ')' },
        { text = 'COMPUTER ID: ' .. os.getComputerID() .. '  LABEL: ' .. tostring(os.getComputerLabel() or 'UNNAMED') },
        { text = 'REDNET MODEMS: ' .. #opened .. '  PERIPHERALS: ' .. #peripheral.getNames() },
        { text = 'FREE DISK: ' .. tostring(fs.getFreeSpace('/')) .. ' BYTES' },
        { text = 'PROJECTS: ' .. Data.count('projects') .. '  EXPERIMENTS: ' .. Data.count('experiments') },
        { text = 'MISSIONS: ' .. Data.count('missions') .. '  PERSONNEL: ' .. Data.count('personnel') },
        { text = 'OUTPUT STATES', color = UI.accent() }
    }
    local names = {}
    for name in pairs(outputs) do names[#names + 1] = name end
    table.sort(names)
    for _, name in ipairs(names) do
        local state = outputs[name]
        lines[#lines + 1] = { text = name .. ': ' .. (state and 'ON' or 'OFF'), color = state and colors.lime or colors.gray }
    end
    lines[#lines + 1] = { text = 'SENSOR STATES', color = UI.accent() }
    names = {}
    for name in pairs(sensors) do names[#names + 1] = name end
    table.sort(names)
    for _, name in ipairs(names) do
        local state = sensors[name]
        lines[#lines + 1] = { text = name .. ': ' .. (state and 'TRIGGERED' or 'CLEAR'), color = state and colors.red or colors.lime }
    end
    UI.block(lines, 'SYSTEM STATUS')
end

local function outputMenu()
    local names = {}
    for name in pairs(cfg.outputs or {}) do names[#names + 1] = name end
    table.sort(names)
    if #names == 0 then
        note('NO OUTPUTS CONFIGURED', colors.gray)
        return
    end
    while true do
        local states = Control.outputStatus(cfg.outputs or {})
        local labels = {}
        for i, name in ipairs(names) do
            local item = cfg.outputs[name]
            local tag = (item and item.mode == 'pulse') and 'PULSE' or (states[name] and 'ON' or 'OFF')
            labels[i] = name .. '  [' .. tag .. ']'
        end
        local choice = UI.menu("INFRASTRUCTURE / OUTPUT CONTROL", labels)
        if not choice then return end
        local _, msg = Control.toggle(cfg.outputs, names[choice])
        Log.write("CONTROL", msg)
    end
end

local function sensorsMenu()
    local lines = {}
    local sensors = Control.readSensors(cfg.sensors or {})
    local names = {}
    for name in pairs(sensors) do names[#names + 1] = name end
    table.sort(names)
    for _, name in ipairs(names) do
        local state = sensors[name]
        lines[#lines + 1] = { text = name .. ' : ' .. (state and 'TRIGGERED' or 'CLEAR'), color = state and colors.red or colors.lime }
    end
    if #lines == 0 then lines[1] = { text = 'NO SENSORS CONFIGURED' } end
    UI.block(lines, 'SECURITY & SENSORS')
end

local function defconMenu()
    local order={1,2,3,4,5,6}
    while true do
        local level, info, by, at = Alert.info()
        local options = {}
        for _,lv in ipairs(order) do
            local policy=Alert.policy(lv)
            options[#options+1]='DEFCON '..lv..' / '..Alert.levels()[lv].name..(lv==level and '   <ACTIVE>' or '')
        end
        options[#options+1]='VIEW LEVEL RESTRICTIONS'
        options[#options+1]='RETURN'
        local n=UI.menu('DEFCON '..level..' '..info.name,options)
        if not n or n==#options then return end
        if n==#options-1 then
            local lines={}
            for _,lv in ipairs(order) do
                local p=Alert.policy(lv)
                lines[#lines+1]={text='DEFCON '..lv..' / '..p.title,color=lv==6 and colors.red or colors.orange}
                lines[#lines+1]={text=p.desc}
            end
            lines[#lines+1]={text='BLACK SEAL TIMER IS CINEMATIC; NO FILE DELETION',color=colors.gray}
            UI.block(lines,'DEFCON / SECURITY DIRECTIVES')
        else
            local lv=order[n]
            if lv~=level then
                local go=true
                if lv==5 then go=UI.confirm('ENGAGE BLACK SEAL? CONFIGURED LOCKDOWN OUTPUTS WILL ACTIVATE','MAXIMUM ALERT') end
                if lv==6 then go=UI.confirm('ENGAGE WICKED RISES? EXTERNAL MONITORS WILL BE OVERRIDDEN','ANOMALY PROTOCOL') end
                if level==6 and lv~=1 then go=false;note('WICKED RISES REQUIRES DEFCON 1 RESET',colors.red) end
                if level==5 and lv~=1 then go=false;note('BLACK SEAL REQUIRES DEFCON 1 RESET',colors.red) end
                if go then Alert.change(lv,session.name) end
            end
        end
    end
end

local function inventoryMenu()
    local inventories = Peripherals.inventories()
    local lines = {}
    if #inventories == 0 then lines[1] = { text = 'NO COMPATIBLE INVENTORIES' } end
    for _, inv in ipairs(inventories) do lines[#lines + 1] = { text = inv.name .. ' | ITEMS: ' .. inv.itemCount } end
    UI.block(lines, 'LOGISTICS / STORAGE')
end

local function devicesMenu()
    local devices = Peripherals.list()
    local lines = {}
    for _, d in ipairs(devices) do lines[#lines + 1] = { text = d.name .. ' | ' .. d.type } end
    if #lines == 0 then lines[1] = { text = 'NO DEVICES FOUND' } end
    UI.block(lines, 'DEVICE REGISTRY')
end

---------------------------------------------------------------- projects / experiments
local statusPresets = { 'PLANNING', 'ACTIVE', 'ON HOLD', 'COMPLETE', 'CANCELLED' }
local classPresets = { 'PUBLIC', 'RESTRICTED', 'CONFIDENTIAL', 'SECRET', 'TOP SECRET' }
local projectFields = {
    { 'name', 'NAME' }, { 'classification', 'CLASSIFICATION', classPresets },
    { 'description', 'DESCRIPTION' }, { 'status', 'STATUS', statusPresets }
}

local function recordView(title, r)
    UI.block({
        { text = tostring(r.name or 'UNNAMED'), color = UI.accent() },
        { text = 'ID: ' .. tostring(r.id) },
        { text = 'CLASSIFICATION: ' .. tostring(r.classification or '-') },
        { text = 'DESCRIPTION: ' .. tostring(r.description or '-') },
        { text = 'STATUS: ' .. tostring(r.status or '-') },
        { text = 'OWNER: ' .. tostring(r.owner or '-') },
        { text = 'CREATED: ' .. tostring(r.created or '-') },
        { text = 'UPDATED: ' .. tostring(r.updated or '-') }
    }, title .. ' / RECORD')
end

local function confirmDelete(r)
    UI.header('DELETE / CONFIRMATION')
    term.setCursorPos(1, 6)
    print('Delete ' .. tostring(r.name or r.codename) .. '?')
    print('The file is moved to data/archives (recoverable).')
    write('Type DELETE: ')
    return read() == 'DELETE'
end

local function projectActions(kind, title, r)
    while r do
        local n = UI.menu(title .. ' / ' .. tostring(r.name or 'UNNAMED'),
            { 'VIEW RECORD', 'EDIT RECORD', 'DELETE RECORD', 'RETURN' })
        if not n or n == 4 then return end
        if n == 1 then
            recordView(title, r)
        elseif n == 2 then
            if Alert.get()==3 then note('DEFCON 3 / RECORDS READ ONLY',colors.red);return end
            local new = recordForm(title, projectFields, r, kind)
            if tostring(new.name or ''):match('^%s*$') then
                note('NAME IS REQUIRED', colors.red)
            elseif Data.update(kind, r.id, new) then
                r = Data.read(kind, r.id) or r
                note('RECORD UPDATED', colors.lime)
            else
                note('SAVE FAILED', colors.red)
            end
        elseif n == 3 then
            if Alert.get()==3 then note('DEFCON 3 / DELETE DISABLED',colors.red);return end
            if confirmDelete(r) then
                if Data.delete(kind, r.id) then
                    note('RECORD DELETED', colors.lime)
                    return
                end
                note('DELETE FAILED', colors.red)
            end
        end
    end
end

local function projectMenu(kind, title)
    while true do
        local choice = UI.menu(title, { 'REGISTER NEW RECORD', 'LIST / OPEN RECORDS', 'RETURN' })
        if not choice or choice == 3 then return end
        if choice == 1 then
            if Alert.get()==3 then note('DEFCON 3 / CREATION DISABLED',colors.red);return end
            local rec = recordForm(title, projectFields, nil, kind)
            if tostring(rec.name or ''):match('^%s*$') then
                note('NAME IS REQUIRED', colors.red)
            else
                rec.owner = session.name
                local ok, id = Data.create(kind, rec)
                note(ok and ('RECORD CREATED: ' .. tostring(id)) or 'SAVE FAILED', ok and colors.lime or colors.red)
            end
        else
            while true do
                local records = Data.list(kind)
                if #records == 0 then note('NO RECORDS FOUND', colors.gray); break end
                local options = {}
                for _, r in ipairs(records) do
                    options[#options + 1] = tostring(r.name or 'UNNAMED') .. ' [' .. tostring(r.status or '-') .. ']'
                end
                local selected = UI.menu(title .. ' / ' .. #records .. ' RECORDS', options)
                if not selected then break end
                projectActions(kind, title, records[selected])
            end
        end
    end
end

---------------------------------------------------------------- missions
local missionStatus = { 'PLANNED', 'ACTIVE', 'ON HOLD', 'COMPLETE', 'FAILED', 'ABORTED' }
local missionFields = {
    { 'name', 'MISSION NAME' }, { 'objective', 'OBJECTIVE' }, { 'location', 'AREA / LOCATION' },
    { 'commander', 'COMMANDER' }, { 'threat', 'THREAT LEVEL (0-5)' },
    { 'status', 'STATUS', missionStatus }, { 'briefing', 'BRIEFING' }
}

local function splitTeam(text)
    local out = {}
    for part in tostring(text or ''):gmatch('[^,]+') do
        local t = part:gsub('^%s+', ''):gsub('%s+$', '')
        if t ~= '' then out[#out + 1] = t end
    end
    return out
end

local function assignTeam(m)
    while true do
        local team = splitTeam(m.team)
        local inTeam = {}
        for _, n in ipairs(team) do inTeam[n] = true end
        local people = Data.list('personnel')
        if #people == 0 then note('NO PERSONNEL REGISTERED', colors.gray); return m end
        local options = {}
        for _, p in ipairs(people) do
            options[#options + 1] = (inTeam[tostring(p.name)] and '[X] ' or '[ ] ') .. tostring(p.name)
        end
        options[#options + 1] = 'DONE'
        local n = UI.menu('ASSIGN TEAM / ' .. #team .. ' ASSIGNED', options)
        if not n or n == #options then return m end
        local name = tostring(people[n].name)
        local newTeam = {}
        if inTeam[name] then
            for _, t in ipairs(team) do if t ~= name then newTeam[#newTeam + 1] = t end end
        else
            newTeam = team
            newTeam[#newTeam + 1] = name
        end
        m.team = table.concat(newTeam, ', ')
        if Data.update('missions', m.id, m) then m = Data.read('missions', m.id) or m end
    end
end

local function missionView(r)
    local lv = tonumber(r.threat)
    UI.block({
        { text = '[ MSN / OPERATION ]', color = UI.accent() },
        { text = tostring(r.name or 'UNNAMED'), color = colors.white },
        { text = 'STATUS: ' .. tostring(r.status or 'PLANNED'), color = colors.yellow },
        { text = 'THREAT: ' .. tostring(r.threat or '-'), color = lv and threatColors[lv] or colors.gray },
        { text = 'OBJECTIVE: ' .. tostring(r.objective or '-') },
        { text = 'LOCATION: ' .. tostring(r.location or '-') },
        { text = 'COMMANDER: ' .. tostring(r.commander or '-') },
        { text = 'TEAM: ' .. ((r.team and r.team ~= '') and r.team or 'NOT ASSIGNED') },
        { text = 'BRIEFING: ' .. tostring(r.briefing or '-') },
        { text = 'AFTER-ACTION: ' .. ((r.aar and r.aar ~= '') and r.aar or 'PENDING'), color = colors.lightGray },
        { text = 'ID: ' .. tostring(r.id) .. '  UPDATED: ' .. tostring(r.updated or '-'), color = colors.gray }
    }, 'MISSION FILE')
end

local function missionActions(r)
    while r do
        local n = UI.menu('MISSION / ' .. tostring(r.name or 'UNNAMED'),
            { 'VIEW FILE', 'EDIT FILE', 'SET STATUS', 'ASSIGN TEAM', 'AFTER-ACTION REPORT', 'DELETE', 'RETURN' })
        if not n or n == 7 then return end
        if n == 1 then missionView(r)
        elseif n == 2 then
            local new = recordForm('MISSION', missionFields, r, 'missions')
            if tostring(new.name or ''):match('^%s*$') then note('NAME IS REQUIRED', colors.red)
            elseif Data.update('missions', r.id, new) then r = Data.read('missions', r.id) or r; note('MISSION UPDATED', colors.lime)
            else note('SAVE FAILED', colors.red) end
        elseif n == 3 then
            local opts = {}
            for _, s in ipairs(missionStatus) do opts[#opts + 1] = s end
            opts[#opts + 1] = 'CANCEL'
            local s = UI.menu('SET STATUS / CURRENT: ' .. tostring(r.status or 'PLANNED'), opts)
            if s and s <= #missionStatus then
                r.status = missionStatus[s]
                if Data.update('missions', r.id, r) then
                    r = Data.read('missions', r.id) or r
                    Alert.announce('MISSION', 'MISSION ' .. tostring(r.name) .. ': ' .. tostring(r.status))
                end
            end
        elseif n == 4 then r = assignTeam(r)
        elseif n == 5 then
            UI.header('AFTER-ACTION REPORT')
            term.setCursorPos(1, 6)
            local text = ask('REPORT', r.aar)
            r.aar = text
            if Data.update('missions', r.id, r) then r = Data.read('missions', r.id) or r; note('REPORT SAVED', colors.lime)
            else note('SAVE FAILED', colors.red) end
        elseif n == 6 then
            if confirmDelete(r) and Data.delete('missions', r.id) then note('MISSION DELETED', colors.lime); return end
        end
    end
end

local function missionMenu()
    while true do
        local choice = UI.menu('OPERATIONS / MISSIONS', { 'REGISTER NEW MISSION', 'LIST / OPEN MISSIONS', 'RETURN' })
        if not choice or choice == 3 then return end
        if choice == 1 then
            local rec = recordForm('MISSION', missionFields, nil, 'missions')
            if tostring(rec.name or ''):match('^%s*$') then note('NAME IS REQUIRED', colors.red)
            else
                if rec.status == '' then rec.status = 'PLANNED' end
                rec.team = ''
                local ok, id = Data.create('missions', rec)
                note(ok and ('MISSION CREATED: ' .. tostring(id)) or 'SAVE FAILED', ok and colors.lime or colors.red)
            end
        else
            while true do
                local records = Data.list('missions')
                if #records == 0 then note('NO MISSIONS REGISTERED', colors.gray); break end
                local options = {}
                for _, r in ipairs(records) do
                    options[#options + 1] = tostring(r.name or 'UNNAMED') .. ' [' .. tostring(r.status or 'PLANNED') .. ']'
                end
                local selected = UI.menu('MISSIONS / ' .. #records, options)
                if not selected then break end
                missionActions(records[selected])
            end
        end
    end
end

---------------------------------------------------------------- relations, search, timeline
local allKinds = { 'projects', 'experiments', 'missions', 'personnel', 'replikas', 'threats', 'incidents', 'korps', 'korps_scientists' }
local classifiedKinds = { replikas = true, threats = true, incidents = true, korps = true, korps_scientists = true }

local function unlockClassified()
    if Intelligence.unlock then return Intelligence.unlock() and true or false end
    return false
end

local function recordName(r) return tostring(r.name or r.codename or 'UNNAMED') end

-- Prompt a query and let the operator pick one record. Returns kind, record.
local function pickRecord(kinds, title)
    UI.header(title or 'SELECT FILE')
    term.setCursorPos(3, 6)
    term.setTextColor(colors.yellow)
    write('SEARCH (blank = all, :back = cancel): ')
    term.setTextColor(colors.white)
    local q = read()
    if q:lower() == ':back' then return nil end
    local results = Data.search(q, kinds)
    if #results == 0 then note('NO MATCHES', colors.gray); return nil end
    local options = {}
    for _, x in ipairs(results) do
        options[#options + 1] = '[' .. Data.code(x.kind) .. '] ' .. recordName(x.record)
    end
    local n = UI.menu((title or 'SELECT FILE') .. ' / ' .. #results, options)
    if not n then return nil end
    return results[n].kind, results[n].record
end

local linkLabels = { 'MEMBER OF', 'LEADS', 'ALLY OF', 'ENEMY OF', 'CREATED BY', 'LOCATED AT', 'INVOLVED IN', 'TARGET OF', 'ASSIGNED TO', 'RELATED' }

local function recordLinks(kind, rec, kinds)
    while true do
        local links = Links.forRecord(kind, rec.id)
        local options = {}
        for _, l in ipairs(links) do
            local target = Data.read(l.kind, l.id)
            options[#options + 1] = l.dir .. ' ' .. tostring(l.label) .. ': [' .. Data.code(l.kind) .. '] ' ..
                (target and recordName(target) or 'MISSING FILE')
        end
        options[#options + 1] = '[ ADD LINK ]'
        options[#options + 1] = '[ VIEW THIS FILE ]'
        options[#options + 1] = 'RETURN'
        local n = UI.menu('RELATIONS / [' .. Data.code(kind) .. '] ' .. recordName(rec), options)
        if not n or n == #options then return end
        if n == #options - 1 then
            genericView(rec, 'FILE VIEWER')
        elseif n == #options - 2 then
            local tk, tr = pickRecord(kinds, 'LINK TARGET')
            if tk then
                UI.header('LINK LABEL')
                term.setCursorPos(1, 6)
                local label = ask('RELATION (TAB COMPLETES)', nil, completer(nil, nil, linkLabels)):upper()
                local ok, err = Links.add(kind, rec.id, tk, tr.id, label)
                if ok then Log.write('AUDIT', 'LINK ' .. kind .. ' ' .. rec.id .. ' -> ' .. tk .. ' ' .. tr.id) end
                note(ok and 'LINK CREATED' or tostring(err or 'SAVE FAILED'), ok and colors.lime or colors.red)
            end
        else
            local l = links[n]
            local sub = UI.menu('LINK / ' .. tostring(l.label), { 'OPEN LINKED FILE', 'REMOVE LINK', 'RETURN' })
            if sub == 1 then
                local target = Data.read(l.kind, l.id)
                if target then genericView(target) else note('FILE NO LONGER EXISTS', colors.red) end
            elseif sub == 2 then
                if Links.remove(l.index) then Log.write('AUDIT', 'UNLINK ' .. kind .. ' ' .. rec.id) end
            end
        end
    end
end

local function relationMap()
    if not unlockClassified() then return end
    local kind, rec = pickRecord(allKinds, 'RELATION MAP')
    if kind then recordLinks(kind, rec, allKinds) end
end

local function globalSearch()
    local classified = unlockClassified()
    local kinds = { 'projects', 'experiments', 'missions', 'personnel' }
    if classified then
        for _, k in ipairs({ 'replikas', 'threats', 'incidents', 'korps', 'korps_scientists' }) do kinds[#kinds + 1] = k end
    end
    UI.header('GLOBAL SEARCH')
    term.setCursorPos(3, 6)
    term.setTextColor(colors.lightGray)
    write('Searches names, status, location, notes, IDs...')
    term.setCursorPos(3, 8)
    term.setTextColor(colors.yellow)
    write('QUERY (blank = cancel): ')
    term.setTextColor(colors.white)
    local q = read()
    if q == '' then return end
    Log.write('SEARCH', 'Global search' .. (classified and ' (classified)' or ''))
    local results = Data.search(q, kinds)
    if #results == 0 then
        note('NO MATCHES' .. (classified and '' or ' (CLASSIFIED ARCHIVES NOT SEARCHED)'), colors.gray)
        return
    end
    local sortModes = { 'NAME', 'THREAT', 'TYPE' }
    local mode = 1
    while true do
        table.sort(results, function(a, b)
            if mode == 2 then
                local x, y = tonumber(a.record.threat) or -1, tonumber(b.record.threat) or -1
                if x ~= y then return x > y end
            elseif mode == 3 then
                if a.kind ~= b.kind then return a.kind < b.kind end
            end
            return recordName(a.record):lower() < recordName(b.record):lower()
        end)
        local options = {}
        for _, x in ipairs(results) do
            local lv = tonumber(x.record.threat)
            options[#options + 1] = '[' .. Data.code(x.kind) .. '] ' .. recordName(x.record) .. (lv and ('  LV' .. lv) or '')
        end
        options[#options + 1] = '[ SORT: ' .. sortModes[mode] .. ' ]'
        local n = UI.menu('GLOBAL SEARCH / ' .. #results .. ' MATCHES', options)
        if not n then return end
        if n == #options then
            mode = mode % #sortModes + 1
        else
            local x = results[n]
            local sub = UI.menu(recordName(x.record), { 'VIEW FILE', 'RELATIONS', 'RETURN' })
            if sub == 1 then genericView(x.record)
            elseif sub == 2 and (classified or not classifiedKinds[x.kind]) then recordLinks(x.kind, x.record, kinds) end
        end
    end
end

local function incidentTimeline()
    if not unlockClassified() then return end
    local filters = { { 'ALL INCIDENTS', 0 }, { 'THREAT 3 OR HIGHER', 3 }, { 'THREAT 4 OR HIGHER', 4 }, { 'CRITICAL ONLY (5)', 5 } }
    while true do
        local labels = {}
        for i, f in ipairs(filters) do labels[i] = f[1] end
        labels[#labels + 1] = 'RETURN'
        local n = UI.menu('INCIDENT TIMELINE / FILTER', labels)
        if not n or n == #labels then return end
        local minimum = filters[n][2]
        local list = {}
        for _, r in ipairs(Data.list('incidents')) do
            if (tonumber(r.threat) or 0) >= minimum then list[#list + 1] = r end
        end
        table.sort(list, function(a, b)
            return tostring(a.event_time or a.created or '') > tostring(b.event_time or b.created or '')
        end)
        local lines = {}
        for _, r in ipairs(list) do
            local lv = tonumber(r.threat) or 0
            lines[#lines + 1] = { text = tostring(r.event_time or r.created or '?') .. '  LV' .. lv .. '  ' .. recordName(r), color = threatColors[math.max(0, math.min(5, lv))] }
            lines[#lines + 1] = { text = '   ' .. tostring(r.location or '-') .. ' | ' .. tostring(r.status or '-'), color = colors.gray }
        end
        if #lines == 0 then lines[1] = { text = 'NO INCIDENTS MATCH', color = colors.gray } end
        UI.block(lines, 'INCIDENT TIMELINE (NEWEST FIRST)')
    end
end

---------------------------------------------------------------- briefing
local function briefingMenu()
    while true do
        local n = UI.menu('BRIEFING / REPORTS', { 'VIEW DAILY BRIEFING', 'PRINT BRIEFING', 'SAVE TO ARCHIVES', 'RETURN' })
        if not n or n == 4 then return end
        local lines = Report.build(cfg)
        if n == 1 then UI.block(lines, 'DAILY BRIEFING')
        elseif n == 2 then
            local ok, msg = Report.print(Report.plain(lines), 'OBLIVIO BRIEFING')
            Log.write('REPORT', 'Briefing print: ' .. tostring(msg))
            note(msg, ok and colors.lime or colors.red)
        elseif n == 3 then
            local path = Report.save(Report.plain(lines))
            Log.write('REPORT', 'Briefing saved')
            note(path and ('SAVED: ' .. path) or 'SAVE FAILED', path and colors.lime or colors.red)
        end
    end
end

---------------------------------------------------------------- log viewer
local logFilters = {
    { 'ALL EVENTS', nil },
    { 'SECURITY / AUTHENTICATION', { AUTH = true, NETWORK_AUTH = true, MOBILE_AUTH = true, VAULT = true } },
    { 'SENSORS / ALERTS / LOCKDOWN', { SENSOR = true, DEFCON = true, LOCKDOWN = true } },
    { 'INFRASTRUCTURE CONTROL', { CONTROL = true, REMOTE_CONTROL = true, MOBILE_CONTROL = true } },
    { 'AUDIT TRAIL (WHO CHANGED WHAT)', { AUDIT = true, MOBILE_WRITE = true, DATABASE = true, INTEL = true, PERSONNEL = true, ADMIN = true } },
    { 'CHAIN OF CUSTODY (FILE ACCESS)', { CUSTODY = true, SEARCH = true } }
}

local function logsMenu()
    while true do
        local labels = {}
        for i, f in ipairs(logFilters) do labels[i] = f[1] end
        labels[#labels + 1] = 'RETURN'
        local n = UI.menu('EVENT LOG / AUDIT', labels)
        if not n or n == #labels then return end
        local filter = logFilters[n][2]
        local entries = Log.readLast(500)
        local lines = {}
        for i = #entries, 1, -1 do
            local cat = entries[i]:match('^%S+ %S+ | (%S+) |')
            if not filter or (cat and filter[cat]) then
                local color = colors.lightGray
                if cat == 'SENSOR' or cat == 'DEFCON' or cat == 'LOCKDOWN' then color = colors.orange
                elseif cat == 'AUTH' or cat == 'MOBILE_AUTH' or cat == 'NETWORK_AUTH' then color = colors.yellow
                elseif cat == 'CUSTODY' or cat == 'AUDIT' then color = colors.cyan end
                lines[#lines + 1] = { text = entries[i]:sub(12), color = color }
                if #lines >= 60 then break end
            end
        end
        if #lines == 0 then lines[1] = { text = 'NO EVENTS FOUND', color = colors.gray } end
        UI.block(lines, labels[n] .. ' (NEWEST FIRST)')
    end
end

---------------------------------------------------------------- administration
local function operatorMenu()
    while true do
        local ops = Access.list()
        local options = {}
        for _, o in ipairs(ops) do options[#options + 1] = o.name .. '  [L' .. o.level .. ' ' .. Access.levels[o.level] .. ']' end
        options[#options + 1] = '[ ADD OPERATOR ]'
        options[#options + 1] = 'RETURN'
        local n = UI.menu('OPERATORS / ' .. #ops .. ' REGISTERED', options)
        if not n or n == #options then return end
        if n == #options - 1 then
            UI.header('NEW OPERATOR')
            term.setCursorPos(1, 6)
            local name = ask('CALLSIGN (A-Z, 0-9)')
            term.setTextColor(colors.lightGray); write('ACCESS CODE (4+): ')
            term.setTextColor(colors.white); local pin = read('*')
            term.setTextColor(colors.lightGray); write('CONFIRM CODE: ')
            term.setTextColor(colors.white); local pin2 = read('*')
            if pin ~= pin2 then
                note('CODES DO NOT MATCH', colors.red)
            else
                local lv = UI.menu('CLEARANCE LEVEL', { 'L1 RECRUIT', 'L2 RESEARCHER', 'L3 SECURITY', 'L4 COMMAND', 'CANCEL' })
                if lv and lv <= 4 then
                    local ok, err = Access.add(name, pin, lv, tostring(cfg.pin))
                    if ok then Log.write('ADMIN', 'Operator registered: ' .. tostring(name):upper() .. ' L' .. lv) end
                    note(ok and 'OPERATOR REGISTERED' or tostring(err or 'FAILED'), ok and colors.lime or colors.red)
                end
            end
        else
            local op = ops[n]
            local sub = UI.menu('OPERATOR / ' .. op.name, { 'CHANGE CLEARANCE', 'RESET ACCESS CODE', 'REMOVE OPERATOR', 'RETURN' })
            if sub == 1 then
                local lv = UI.menu('NEW CLEARANCE FOR ' .. op.name, { 'L1 RECRUIT', 'L2 RESEARCHER', 'L3 SECURITY', 'L4 COMMAND', 'CANCEL' })
                if lv and lv <= 4 and Access.setLevel(op.name, lv) then
                    Log.write('ADMIN', 'Clearance of ' .. op.name .. ' set to L' .. lv)
                    note('CLEARANCE UPDATED', colors.lime)
                end
            elseif sub == 2 then
                UI.header('RESET ACCESS CODE')
                term.setCursorPos(1, 6)
                term.setTextColor(colors.lightGray); write('NEW CODE (4+): ')
                term.setTextColor(colors.white); local pin = read('*')
                local ok, err = Access.setPin(op.name, pin, tostring(cfg.pin))
                if ok then Log.write('ADMIN', 'Access code reset for ' .. op.name) end
                note(ok and 'CODE UPDATED' or tostring(err or 'FAILED'), ok and colors.lime or colors.red)
            elseif sub == 3 then
                if UI.confirm('REMOVE OPERATOR ' .. op.name .. '?') and Access.remove(op.name) then
                    Log.write('ADMIN', 'Operator removed: ' .. op.name)
                    note('OPERATOR REMOVED', colors.lime)
                end
            end
        end
    end
end

local function trashMenu()
    while true do
        local items = Data.trash()
        if #items == 0 then note('TRASH IS EMPTY', colors.gray); return end
        local options = {}
        for _, t in ipairs(items) do options[#options + 1] = '[' .. Data.code(t.kind) .. '] ' .. t.name end
        local n = UI.menu('TRASH RECOVERY / ' .. #items .. ' FILES', options)
        if not n then return end
        local t = items[n]
        local sub = UI.menu(t.name, { 'RESTORE FILE', 'DELETE PERMANENTLY', 'RETURN' })
        if sub == 1 then
            local ok = Data.restore(t.kind, t.id)
            note(ok and 'FILE RESTORED' or 'RESTORE FAILED (ID IN USE?)', ok and colors.lime or colors.red)
        elseif sub == 2 then
            if UI.confirm('PERMANENTLY DELETE ' .. t.name .. '?') then
                Data.purge(t.kind, t.id)
                note('FILE PURGED', colors.lime)
            end
        end
    end
end

local function exportImportMenu()
    while true do
        local n = UI.menu('EXPORT / IMPORT', { 'EXPORT A CATEGORY', 'IMPORT EXPORT FILE', 'RETURN' })
        if not n or n == 3 then return end
        if n == 1 then
            local labels = {}
            for i, k in ipairs(allKinds) do labels[i] = k:upper() .. ' (' .. Data.count(k) .. ')' end
            labels[#labels + 1] = 'CANCEL'
            local k = UI.menu('EXPORT CATEGORY', labels)
            if k and k <= #allKinds then
                local path, count = Data.export(allKinds[k])
                note(path and (count .. ' RECORDS -> ' .. path .. '  (NOT ENCRYPTED)') or 'EXPORT FAILED', path and colors.lime or colors.red)
            end
        else
            local files = Data.exports()
            if #files == 0 then note('NO EXPORT FILES IN data/archives', colors.gray)
            else
                local labels = {}
                for i, f in ipairs(files) do labels[i] = f:gsub('^data/archives/', '') end
                labels[#labels + 1] = 'CANCEL'
                local k = UI.menu('IMPORT FILE', labels)
                if k and k <= #files and UI.confirm('IMPORT AS NEW RECORDS?') then
                    local count, kind = Data.import(files[k])
                    note(count and (count .. ' RECORDS IMPORTED INTO ' .. tostring(kind):upper()) or tostring(kind), count and colors.lime or colors.red)
                end
            end
        end
    end
end

local function backupRun()
    if not fs.exists('oblivio_backup_manager.lua') then
        note('oblivio_backup_manager.lua NOT FOUND', colors.red)
        return
    end
    Log.write('ADMIN', 'Backup manager opened')
    shell.run('oblivio_backup_manager.lua')
end

local function helpScreen()
    UI.block({
        { text = 'NAVIGATION', color = UI.accent() },
        { text = 'W/S or arrows move. ENTER/SPACE selects.' },
        { text = 'Type a number + ENTER to jump. Q/ESC goes back.' },
        { text = 'In forms: TAB shows options; F2 selects BACK/EXIT.' },
        { text = ' ' },
        { text = 'CLEARANCE LEVELS', color = UI.accent() },
        { text = 'L1 RECRUIT: status, sensors, help' },
        { text = 'L2 RESEARCHER: projects, missions, search' },
        { text = 'L3 SECURITY: infrastructure, DEFCON, logs, reports' },
        { text = 'L4 COMMAND: classified files, personnel, relations' },
        { text = 'L5 SUPREME (ADMIN PIN): operators, trash, backup' },
        { text = ' ' },
        { text = 'ALERTS', color = UI.accent() },
        { text = 'DEFCON 1-5 is broadcast by radio to every Pocket.' },
        { text = 'DEFCON 5 engages cfg.lockdown_outputs if set.' },
        { text = 'Sensors auto-raise DEFCON 3 (cfg.auto_defcon=false disables).' },
        { text = ' ' },
        { text = 'config.lua OPTIONS', color = UI.accent() },
        { text = "theme = 'military' | 'amber' | 'phosphor' | 'ice'" },
        { text = "lockdown_outputs = { 'door_a', 'siren' }" },
        { text = 'lockdown_release = false  (keep lockdown after DEFCON 5)' }
    }, 'HELP / MANUAL')
end

local function adminMenu()
    local items = {
        { 'AUDIO CONTROL CENTER', function() dofile('lib/distributed_alarm.lua').menu(UI) end },
        { 'ENDER ALARM GRID / MOTION', function() dofile('lib/ender_alarm_grid.lua').menu(UI) end },
        { 'OPERATORS / CLEARANCE', operatorMenu },
        { 'TRASH RECOVERY', trashMenu },
        { 'EXPORT / IMPORT', exportImportMenu },
        { 'BACKUP MANAGER', backupRun },
        { 'VERSION CLEANUP / STORAGE', function() dofile('lib/version_cleanup.lua').menu(UI) end },
        { 'DATA CORE / REMOTE ARCHIVES 6.3', function() dofile('lib/datacore_client.lua').menu() end },
        { 'DEVICE REGISTRY', devicesMenu },
        { 'LOGISTICS / STORAGE', inventoryMenu }
    }
    while true do
        local labels = {}
        for i, it in ipairs(items) do labels[i] = it[1] end
        labels[#labels + 1] = 'RETURN'
        local n = UI.menu('ADMINISTRATION', labels)
        if not n or n == #labels then return end
        items[n][2]()
    end
end

local function tacticalMenu()
    local items = {
        { 'RELATION MAP', relationMap },
        { 'INCIDENT TIMELINE', incidentTimeline },
        { 'DAILY BRIEFING / REPORTS', briefingMenu }
    }
    while true do
        local labels = {}
        for i, it in ipairs(items) do labels[i] = it[1] end
        labels[#labels + 1] = 'RETURN'
        local n = UI.menu('TACTICAL TOOLS', labels)
        if not n or n == #labels then return end
        items[n][2]()
    end
end

---------------------------------------------------------------- background services
-- Watches sensors: logs transitions, beeps, radio-alerts Pockets, escalates DEFCON.
local function sensorWatcher()
    local last = {}
    local tick = 0
    while running do
        local ok, s = pcall(Control.readSensors, cfg.sensors or {})
        if ok and type(s) == 'table' then
            for name, state in pairs(s) do
                if last[name] ~= nil and last[name] ~= state then
                    Log.write('SENSOR', name .. (state and ' TRIGGERED' or ' CLEARED'))
                    if state then
                        Alert.announce('SENSOR', 'SENSOR TRIGGERED: ' .. name)
                        Alarm.sensor()
                        if cfg.auto_defcon ~= false and Alert.get() >= 1 and Alert.get() < 3 then
                            Alert.change(3, 'AUTO/' .. name)
                        end
                    end
                end
                last[name] = state
            end
        end
        tick = tick + 1
        local defcon=Alert.get()
        if defcon>=3 and defcon<=6 then Alarm.broadcast(defcon) end
        sleep(0.5)
    end
end

local function enderMotionLoop()
    local protocol='oblivio_alarm_grid_73'
    local last={}
    while running do
        local sender,msg=rednet.receive(protocol,0.5)
        if sender and type(msg)=='table' and msg.action=='MOTION' then
            local grid=dofile('lib/ender_alarm_grid.lua').get()
            local now=os.clock()
            local tag=tostring(sender)..':'..tostring(msg.node or '')
            if grid.enabled and grid.motion and #tostring(grid.token)>=12 and msg.token==grid.token and (not last[tag] or now-last[tag]>=grid.cooldown) then
                last[tag]=now
                Log.write('REMOTE_MOTION','NODE '..tag..' / '..tostring(msg.side or 'unknown'))
                Alert.announce('SENSOR','REMOTE MOTION DETECTED: '..tag)
                Alarm.sensor()
                if grid.auto_defcon and Alert.get()<3 then Alert.change(3,'ENDER MOTION/'..tag) end
            end
        end
    end
end

local function networkLoop()
    while true do
        local sender, msg = Net.receive(0.1)
        if sender and msg then
            if PocketServer.handle(sender, msg, cfg) then
                -- handled by authenticated mobile service
            elseif msg.action == "HELLO" then
                Net.send(sender, { action = "WELCOME", computer = os.getComputerID(), name = cfg.system_name })
            elseif msg.action == "AUTH_CHALLENGE" then
                local nonce = Secure.sha256(tostring(os.epoch('utc')) .. ':' .. tostring(math.random()) .. ':' .. tostring(sender) .. ':' .. tostring(os.clock()))
                nodeNonces[sender] = { nonce = nonce, expires = os.clock() + 30 }
                Net.send(sender, { action = "AUTH_CHALLENGE_RESULT", nonce = nonce })
            elseif msg.action == "AUTH" then
                local key = 'node:' .. sender
                local locked = Alert.locked(key)
                local c = nodeNonces[sender]
                nodeNonces[sender] = nil
                local ok = false
                if not locked and c and os.clock() < c.expires and type(msg.proof) == 'string' and cfg.pin ~= nil then
                    ok = msg.proof == Secure.sha256(tostring(cfg.pin) .. ':' .. c.nonce)
                    if ok then Alert.clear(key) else Alert.fail(key) end
                elseif not locked then
                    Alert.fail(key)
                end
                authenticatedNodes[sender] = ok and (os.clock() + 900) or nil
                Net.send(sender, { action = "AUTH_RESULT", ok = ok, locked = locked or nil })
                Log.write("NETWORK_AUTH", "Node " .. sender .. (ok and " authenticated" or (locked and " is locked out" or " failed authentication")))
            elseif msg.action == "POCKET_STATUS" then
                local function num(kind)
                    local ok, c = pcall(Data.count, kind)
                    return ok and c or 0
                end
                local alarms, totalS, on, totalO = 0, 0, 0, 0
                local okS, s = pcall(Control.readSensors, cfg.sensors or {})
                local okO, o = pcall(Control.outputStatus, cfg.outputs or {})
                if okS then for _, v in pairs(s) do totalS = totalS + 1; if v then alarms = alarms + 1 end end end
                if okO then for _, v in pairs(o) do totalO = totalO + 1; if v then on = on + 1 end end end
                local highest, hostiles = 0, 0
                for _, kind in ipairs({ "replikas", "threats", "incidents" }) do
                    local ok, items = pcall(Data.list, kind)
                    if ok and type(items) == "table" then
                        for _, r in ipairs(items) do
                            local n = tonumber(r.threat or r.threat_level)
                            if n then highest = math.max(highest, math.max(0, math.min(5, math.floor(n)))) end
                            if kind == "replikas" and tostring(r.alignment or ""):upper() == "HOSTILE" then hostiles = hostiles + 1 end
                        end
                    end
                end
                Net.send(sender, {
                    action = "POCKET_STATUS_RESULT", core = "ONLINE", node = os.getComputerID(),
                    alarms = alarms, sensors = totalS, outputs_on = on, outputs = totalO,
                    replikas = num("replikas"), hostiles = hostiles, threats = num("threats"),
                    incidents = num("incidents"), projects = num("projects"),
                    experiments = num("experiments"), personnel = num("personnel"),
                    missions = num("missions"), max_threat = highest, defcon = Alert.get()
                })
            elseif msg.action == "STATUS" then
                Net.send(sender, {
                    action = "STATUS_RESULT", core = "ONLINE", defcon = Alert.label(),
                    projects = Data.count("projects"),
                    experiments = Data.count("experiments"),
                    peripherals = #peripheral.getNames()
                })
            elseif msg.action == "CONTROL" and isAuth(sender) and Alert.allows("CONTROL",0) then
                local ok, result = Control.toggle(cfg.outputs or {}, msg.name)
                Net.send(sender, { action = "RESULT", ok = ok, message = result })
                Log.write("REMOTE_CONTROL", "Node " .. sender .. ": " .. tostring(result))
            elseif msg.action == "PROJECT_CREATE" and isAuth(sender) and Alert.get()>=1 and Alert.get()<=2 then
                local ok, id = Log.withActor("NODE " .. sender, Data.create, "projects", type(msg.record) == "table" and msg.record or {})
                Net.send(sender, { action = "RESULT", ok = ok, message = "Project record " .. tostring(id) })
            end
        end
    end
end

---------------------------------------------------------------- main menu
local function intelBadge()
    if session.level < 4 then return nil end
    local hostile = 0
    for _, r in ipairs(Data.list('replikas')) do
        if tostring(r.alignment or ''):upper() == 'HOSTILE' then hostile = hostile + 1 end
    end
    return hostile > 0 and ('!' .. hostile .. ' HOSTILE') or tostring(Data.count('replikas'))
end


-- OBLIVIO 6.0: display control and controlled update discovery.
local Modes=dofile('lib/display_modes.lua')
local Updater=dofile('lib/update_manager.lua')
local function displayControlMenu()
 while true do
  local current=Modes.get()
  local opts={}
  for _,mode in ipairs(Modes.modes) do
   opts[#opts+1]=(mode==current and '[ACTIVE] ' or '[      ] ')..mode
  end
  opts[#opts+1]='RETURN'
  local n=UI.menu('EXTERNAL DISPLAYS / CURRENT: '..current,opts)
  if not n or n>#Modes.modes then return end
  if Modes.set(Modes.modes[n]) then note('DISPLAY MODE: '..Modes.modes[n],colors.lime) end
 end
end
local function updateCenterMenu()
 while true do
  local last=Updater.last()
  local source=Updater.source() or 'NOT CONFIGURED'
  local opts={
   'CHECK FOR UPDATES NOW',
   'SET MANIFEST PASTEBIN ID',
   'DOWNLOAD LAST FOUND INSTALLER',
   'DOWNLOAD INSTALLER BY PASTEBIN ID',
   'RETURN'
  }
  local n=UI.menu('UPDATE CENTER 6.0 / SOURCE '..source,opts)
  if not n or n==5 then return end
  if n==1 then
   UI.header('CHECKING PASTEBIN');UI.center(8,'CONNECTING TO UPDATE SOURCE...',colors.yellow)
   local info,err=Updater.check()
   if info then note('REMOTE '..info.version..' / LOCAL 6.0 / '..(info.new and 'UPDATE AVAILABLE' or 'NO NEW VERSION'),info.new and colors.lime or colors.lightGray)
   else note('CHECK FAILED: '..tostring(err),colors.red) end
  elseif n==2 then
   UI.header('UPDATE SOURCE');UI.center(7,'PASTEBIN MANIFEST ID (NOT FULL URL)',colors.lightGray)
   term.setCursorPos(3,9);local s=read()
   note(Updater.setSource(s) and 'SOURCE SAVED' or 'INVALID ID',colors.yellow)
  elseif n==3 or n==4 then
   local pasteId=last and last.paste or nil
   if n==4 then
    UI.header('MANUAL UPDATE DOWNLOAD');UI.center(7,'INSTALLER PASTEBIN ID',colors.lightGray)
    term.setCursorPos(3,9);pasteId=read()
   end
   if not pasteId then note('NO UPDATE FOUND YET',colors.yellow)
   else
    UI.header('DOWNLOAD UPDATE');UI.center(7,'DOWNLOAD INSTALLER '..pasteId..' ?',colors.yellow)
    if UI.confirm('SAVE UNTRUSTED CODE FOR REVIEW?') then
     local path,err=Updater.download(pasteId)
     if path then
      UI.header('UPDATE DOWNLOADED')
      UI.center(7,'SAVED: '..path,colors.lime)
      UI.center(9,'REVIEW THE FILE BEFORE EXECUTING',colors.yellow)
      UI.center(11,'NO CODE HAS BEEN EXECUTED',colors.lightGray)
      sleep(3)
     else note('DOWNLOAD FAILED: '..tostring(err),colors.red) end
    end
   end
  end
 end
end

local function bootSequence60()
 local labels={'SECURITY CORE','PERSONNEL ARCHIVE','INTELLIGENCE GRID','TACTICAL CHANNEL','REDNET COMMAND','OBLIVIO OS 6.0 READY'}
 local w,h=term.getSize()
 term.setBackgroundColor(colors.black);term.clear()
 for i,label in ipairs(labels) do
  term.setTextColor(i==#labels and colors.lime or colors.red)
  term.setCursorPos(2,math.min(h,i+2))
  term.write(('[%02d] %s'):format(i,label):sub(1,w-2))
  sleep(0.13)
 end
 sleep(0.25)
end
local function main()
    bootSequence60()
    if not authenticateLocal() then
        UI.header("CENTRAL AUTHENTICATION")
        term.setCursorPos(2, 7)
        term.setTextColor(colors.red)
        term.write("SESSION LOCKED")
        sleep(2)
        return
    end
    Log.write("SYSTEM", "Central command started")
    local entries = {
        { label = 'SYSTEM STATUS & DIAGNOSTICS', level = 1, policy = 'STATUS', run = status },
        { label = 'EXTERNAL DISPLAY CONTROL', level = 3, run = displayControlMenu, badge = Modes.get },
        { label = 'UPDATE CENTER / PASTEBIN', level = 5, run = updateCenterMenu },
        { label = 'INFRASTRUCTURE CONTROL', level = 3, policy = 'CONTROL', run = outputMenu },
        { label = 'DEFCON / ALERT LEVEL', level = 3, policy = 'DEFCON', run = defconMenu },
        { label = 'SECURITY & SENSORS', level = 1, policy = 'SENSORS', run = sensorsMenu },
        { label = 'RESEARCH & PROJECTS', level = 2, policy = 'PROJECTS', run = function() projectMenu('projects', 'RESEARCH & PROJECTS') end, badge = function() return Data.count('projects') end },
        { label = 'EXPERIMENTAL DIVISION', level = 2, policy = 'EXPERIMENTS', run = function() projectMenu('experiments', 'EXPERIMENTAL DIVISION') end, badge = function() return Data.count('experiments') end },
        { label = 'OPERATIONS / MISSIONS', level = 2, run = missionMenu, badge = function() return Data.count('missions') end },
        { label = 'PERSONNEL / MEMBER ARCHIVES', level = 4, run = function() Personnel.menu() end, badge = function() return Data.count('personnel') end },
        { label = 'CLASSIFIED INTELLIGENCE', level = 4, run = function() Intelligence.menu() end, badge = intelBadge },
        { label = 'KORPS / HOSTILE INTELLIGENCE', level = 4, run = function() Intelligence.korpsMenu() end },
        { label = 'TACTICAL TOOLS', level = 3, run = tacticalMenu },
        { label = 'GLOBAL SEARCH', level = 2, run = globalSearch },
        { label = 'EVENT LOG / AUDIT TRAIL', level = 3, policy = 'LOGS', run = logsMenu },
        { label = 'ADMINISTRATION', level = 5, policy = 'ADMIN', run = adminMenu },
        { label = 'HELP / MANUAL', level = 1, run = helpScreen },
        { label = 'SHUTDOWN INTERFACE', level = 1, run = function() running = false end }
    }
    parallel.waitForAny(function()
        while running do
            if fs.exists(WICKED_REBOOT_MARKER) then
                setDisplayAuthorization(false)
                wickedLockScreen()
            end
            local labels = {}
            for i, e in ipairs(entries) do
                local text = e.label
                local allowed=Alert.allows(e.policy or 'GENERAL',session.level)
                if not allowed then
                    text = 'ACCESS DENIED'
                elseif session.level < e.level then
                    text = text .. '  [LOCKED L' .. e.level .. ']'
                elseif e.badge then
                    local ok, b = pcall(e.badge)
                    if ok and b ~= nil then text = text .. '  (' .. tostring(b) .. ')' end
                end
                labels[i] = text
            end
            local choice = UI.menu("CENTRAL | " .. session.name .. " L" .. session.level .. " | " .. Alert.label(), labels)
            if fs.exists(WICKED_REBOOT_MARKER) then
                setDisplayAuthorization(false)
                wickedLockScreen()
            elseif choice == nil then
                running = false
            elseif choice == 0 then
                -- WICKED event from the Pocket authentication service.
                setDisplayAuthorization(false)
                wickedLockScreen()
            else
                local e = entries[choice]
                local allowed,reason=Alert.allows(e.policy or 'GENERAL',session.level)
                if not allowed then
                    Log.write('DEFCON','Blocked '..e.label..' / '..tostring(reason))
                    note(reason,colors.red)
                elseif session.level < e.level then
                    Log.write("AUTH", "Access denied to '" .. e.label .. "' (needs L" .. e.level .. ")")
                    note('ACCESS DENIED - CLEARANCE L' .. e.level .. ' REQUIRED', colors.red)
                else
                    local ok, err = pcall(e.run)
                    if not ok then
                        Log.write("ERROR", tostring(err))
                        note('MODULE ERROR: ' .. tostring(err), colors.red)
                    end
                end
            end
        end
        setDisplayAuthorization(false)
        Log.write("SYSTEM", "Central interface closed")
        Log.setActor(nil)
    end, networkLoop, sensorWatcher, enderMotionLoop)
end

local ok, err = pcall(main)
if not ok then
    Log.write("ERROR", err)
    term.setTextColor(colors.red)
    print("OBLIVIO CORE ERROR: " .. tostring(err))
end
]====]
files['dashboard.lua']=[====[-- OBLIVIO OS 6.2 STABLE / COMMAND CENTER (read-only, DEFCON reactive)
-- Never shows classified record content: only counts, levels and public events.
local cfg=dofile('config.lua')
local Data=dofile('lib/data.lua')
local Control=dofile('lib/control.lua')
local Alert=dofile('lib/alert.lua')
local Log=dofile('lib/log.lua')
local UI=dofile('lib/ui.lua')
local mon=dofile('lib/displays.lua').get('primary')
if not mon then return end
local C=colors
local PersonnelDisplay=dofile('lib/personnel_display.lua')
local Tactical=dofile('lib/tactical_display.lua')
pcall(function() mon.setTextScale(0.5) end)
local started=os.clock()
local cache={}
local function cached(key,ttl,fn,default)
 local e=cache[key];local now=os.clock()
 if e and now-e.t<ttl then return e.v end
 local ok,v=pcall(fn)
 if not ok or v==nil then v=e and e.v or default end
 cache[key]={t=now,v=v}
 return v
end
local function size() return mon.getSize() end
local function line(x,y,n,bg)
 local w,h=size();if y<1 or y>h or x>w then return end
 x=math.max(1,x);n=math.min(n,w-x+1)
 if n<1 then return end
 mon.setBackgroundColor(bg);mon.setCursorPos(x,y);mon.write((' '):rep(n))
end
local function put(x,y,s,fg,bg,limit)
 local w,h=size();if y<1 or y>h or x>w then return end
 s=tostring(s or '');x=math.max(1,x)
 local n=math.min(limit or w,w-x+1)
 if n<1 then return end
 mon.setBackgroundColor(bg or C.black);mon.setTextColor(fg or C.white)
 mon.setCursorPos(x,y);mon.write(s:sub(1,n))
end
local function center(y,s,fg,bg)
 local w=size();s=tostring(s or '')
 put(math.max(1,math.floor((w-#s)/2)+1),y,s,fg,bg)
end
local function sorted(t)
 local k={};for name in pairs(t) do k[#k+1]=name end;table.sort(k);return k
end
local function countTrue(t)
 local n=0;for _,v in pairs(t) do if v then n=n+1 end end;return n
end
local function safeIO()
 local okS,s=pcall(Control.readSensors,cfg.sensors or {})
 local okO,o=pcall(Control.outputStatus,cfg.outputs or {})
 return okS and s or {},okO and o or {}
end
local function counts()
 return cached('counts',4,function()
  local t={}
  for _,k in ipairs(Data.kinds()) do t[k]=Data.count(k) end
  return t
 end,{})
end
local function stats()
 return cached('stats',8,function()
  local levels={0,0,0,0,0,0};local highest,hostile,open=0,0,0
  for _,kind in ipairs({'replikas','threats','incidents','korps','korps_scientists'}) do
   for _,r in ipairs(Data.list(kind)) do
    local lv=tonumber(r.threat or r.threat_level)
    if lv then lv=math.max(0,math.min(5,math.floor(lv)));levels[lv+1]=levels[lv+1]+1;highest=math.max(highest,lv) end
    if kind=='replikas' and tostring(r.alignment or ''):upper()=='HOSTILE' then hostile=hostile+1 end
    if kind=='incidents' then
     local s=tostring(r.status or ''):upper()
     if s~='CLOSED' and s~='RESOLVED' and s~='CONTAINED' then open=open+1 end
    end
   end
  end
  local active=0
  for _,m in ipairs(Data.list('missions')) do if tostring(m.status or ''):upper()=='ACTIVE' then active=active+1 end end
  return {levels=levels,highest=highest,hostile=hostile,open=open,missions=active}
 end,{levels={0,0,0,0,0,0},highest=0,hostile=0,open=0,missions=0})
end
-- Read-only mission priority feed: never changes mission records.
local function priorityMissions()
 return cached('priority_missions',6,function()
  local out={}
  for _,m in ipairs(Data.list('missions')) do
   local lv=tonumber(m.threat or m.threat_level) or 0
   local status=tostring(m.status or ''):upper()
   if lv>=3 and status~='COMPLETE' and status~='COMPLETED' and status~='FAILED' and status~='ABORTED' and status~='CANCELLED' and status~='CANCELED' then
    out[#out+1]={level=math.min(5,math.floor(lv)),name=tostring(m.name or m.id or 'UNNAMED'),objective=tostring(m.objective or 'OBJECTIVE NOT REGISTERED'),status=status}
   end
  end
  table.sort(out,function(a,b) if a.level~=b.level then return a.level>b.level end return a.name<b.name end)
  return out
 end,{})
end
-- Only operational events are shown on public monitors (no audit / vault / auth data).
local publicCats={SENSOR=true,DEFCON=true,LOCKDOWN=true,SYSTEM=true,CONTROL=true,REMOTE_CONTROL=true,MOBILE_CONTROL=true}
local function events(n)
 return cached('events'..n,3,function()
  local out={}
  local entries=Log.readLast(120)
  for i=#entries,1,-1 do
   local time,cat,msg=entries[i]:match('^%S+ (%S+) | (%S+) | (.*)$')
   if cat and publicCats[cat] then
    out[#out+1]={time=time:sub(1,5),cat=cat,msg=msg}
    if #out>=n then break end
   end
  end
  return out
 end,{})
end
local function panel(x,y,w,h,title,accent)
 if w<8 or h<3 then return end
 line(x,y,w,C.gray);put(x+1,y,' '..title..' ',C.black,C.gray,w-2)
 for yy=y+1,y+h-1 do line(x,yy,w,C.black) end
 line(x,y+h-1,w,accent or C.red)
end
local function field(x,y,w,label,value,fg)
 if w<10 then return end
 local v=tostring(value or '-')
 local maxV=math.min(#v,math.max(3,math.floor(w*0.42)))
 local lx=math.max(1,w-maxV-3)
 put(x+1,y,label,C.lightGray,nil,lx)
 put(x+w-maxV-1,y,v:sub(1,maxV),fg or C.white,nil,maxV)
end
local function elapsed()
 local s=math.floor(os.clock()-started)
 return string.format('%02d:%02d:%02d',math.floor(s/3600),math.floor(s/60)%60,s%60)
end
local levelColors={C.lime,C.green,C.cyan,C.yellow,C.orange,C.red}
local function drawLarge(w,h,dc)
 local sensors,outputs=safeIO()
 local alarms=countTrue(sensors);local on=countTrue(outputs)
 local st=stats();local n=counts()
 local left=math.floor((w-4)/3);local mid=math.floor((w-4)/3);local right=w-4-left-mid
 local x1=1;local x2=x1+left+2;local x3=x2+mid+2
 local top=5;local bottom=h-4;local ph=bottom-top+1
 panel(x1,top,left,ph,'01 / SECURITY',C.red)
 panel(x2,top,mid,ph,'02 / INTELLIGENCE',C.red)
 panel(x3,top,right,ph,'03 / OPERATIONS',C.red)
 field(x1,top+2,left,'ALARM',alarms>0 and ('ACTIVE '..alarms) or 'CLEAR',alarms>0 and C.red or C.lime)
 field(x1,top+4,left,'SENSORS',#sorted(sensors),C.white)
 field(x1,top+5,left,'TRIGGERED',alarms,alarms>0 and C.red or C.lime)
 put(x1+1,top+7,'SENSOR GRID',C.yellow)
 local y=top+9
 local keys=sorted(sensors)
 if #keys==0 then put(x1+1,y,'NO SENSORS CONFIGURED',C.gray,nil,left-2) end
 for _,name in ipairs(keys) do
  if y>=bottom-1 then break end
  field(x1,y,left,name,sensors[name] and 'ALERT' or 'CLEAR',sensors[name] and C.red or C.lime);y=y+1
 end
 field(x2,top+2,mid,'REPLIKAS',(n.replikas or 0)..'  HOSTILE '..st.hostile,st.hostile>0 and C.orange or C.cyan)
 field(x2,top+3,mid,'THREATS',n.threats or 0,C.orange)
 field(x2,top+4,mid,'INCIDENTS',(n.incidents or 0)..'  OPEN '..st.open,st.open>0 and C.yellow or C.white)
 field(x2,top+5,mid,'KORPS / SCI',(n.korps or 0)..' / '..(n.korps_scientists or 0),C.red)
 field(x2,top+6,mid,'MAX LEVEL',string.format('%02d / 05',st.highest),st.highest>=4 and C.red or C.lime)
 put(x2+1,top+8,'THREAT DISTRIBUTION',C.yellow,nil,mid-2)
 local peak=1
 for i=1,6 do peak=math.max(peak,st.levels[i]) end
 for lv=0,5 do
  local yy=top+10+lv
  if yy>=bottom then break end
  put(x2+1,yy,'L'..lv,levelColors[lv+1],nil,3)
  local bw=math.max(4,mid-11)
  UI.bar(x2+5,yy,bw,st.levels[lv+1],peak,levelColors[lv+1],mon)
  put(x2+5+bw+1,yy,tostring(st.levels[lv+1]),C.white,nil,3)
 end
 field(x3,top+2,right,'PROJECTS',n.projects or 0,C.cyan)
 field(x3,top+3,right,'EXPERIMENTS',n.experiments or 0,C.cyan)
 field(x3,top+4,right,'MISSIONS',(n.missions or 0)..'  ACTIVE '..st.missions,st.missions>0 and C.lime or C.white)
 field(x3,top+5,right,'PERSONNEL',n.personnel or 0,C.white)
 field(x3,top+7,right,'OUTPUTS ON',on..'/'..#sorted(outputs),C.lime)
 put(x3+1,top+9,'REDSTONE SYSTEMS',C.yellow,nil,right-2)
 local okeys=sorted(outputs);local oy=top+11
 if #okeys==0 then put(x3+1,oy,'NO OUTPUTS CONFIGURED',C.gray,nil,right-2) end
 for _,name in ipairs(okeys) do
  if oy>=bottom-1 then break end
  field(x3,oy,right,name,outputs[name] and 'ON' or 'OFF',outputs[name] and C.lime or C.gray);oy=oy+1
 end
 -- Lower dashboard: use previously empty monitor area for tactical overview.
 local tacticalTop=top+19
 if bottom-tacticalTop>=11 then
  local tactH=math.min(15,math.max(8,math.floor((bottom-tacticalTop)*0.45)))
  local eventTop=tacticalTop+tactH+2
  line(1,tacticalTop-1,w,C.red)
  put(2,tacticalTop-1,'OBLIVIO / TACTICAL INTELLIGENCE OVERVIEW',C.white,C.red,math.max(1,w-3))
  local cw=math.floor((w-2)/2)
  panel(1,tacticalTop,cw,tactH,'HOSTILE ORGANIZATIONS / KORPS',C.red)
  panel(cw+3,tacticalTop,w-cw-2,tactH,'ACTIVE OPERATIONS / MISSION CONTROL',C.red)
  field(1,tacticalTop+2,cw,'KORPS DIVISIONS',n.korps or 0,C.red)
  field(1,tacticalTop+3,cw,'KORPS SCIENTISTS',n.korps_scientists or 0,C.orange)
  field(1,tacticalTop+4,cw,'KNOWN HOSTILES',st.hostile,C.orange)
  field(1,tacticalTop+5,cw,'HIGHEST THREAT',st.highest..' / 5',st.highest>=4 and C.red or C.yellow)
  field(cw+3,tacticalTop+2,w-cw-2,'REGISTERED MISSIONS',n.missions or 0,C.white)
  field(cw+3,tacticalTop+3,w-cw-2,'ACTIVE MISSIONS',st.missions,st.missions>0 and C.orange or C.lime)
  field(cw+3,tacticalTop+4,w-cw-2,'OPEN INCIDENTS',st.open,st.open>0 and C.orange or C.lime)
  field(cw+3,tacticalTop+5,w-cw-2,'FACILITY ALARMS',alarms,alarms>0 and C.red or C.lime)
  -- HIGH-PRIORITY MISSION BOARD / objective excerpts
  local pm=priorityMissions()
  local mx=cw+5;local mw=math.max(10,w-cw-6)
  local my=tacticalTop+7
  if my<tacticalTop+tactH-1 then
   put(mx,my,'PRIORITY MISSIONS  L3-L5  ['..#pm..']',C.yellow,nil,mw);my=my+1
   if #pm==0 then put(mx,my,'NO HIGH-THREAT OPERATIONS',C.lime,nil,mw) end
   for _,m in ipairs(pm) do
    if my+1>=tacticalTop+tactH-1 then break end
    local fg=m.level>=4 and C.red or C.orange
    put(mx,my,'[L'..m.level..'] '..m.name,fg,nil,mw);my=my+1
    put(mx,my,'OBJ: '..m.objective,C.lightGray,nil,mw);my=my+1
   end
  end

  if tactH>=10 then
   local sy=tacticalTop+7
   put(3,sy,'LIVE HOSTILE SCAN / '..(math.floor(os.clock())%2==0 and 'SCANNING' or 'TRACKING'),C.red)
   local sw=math.max(8,cw-9)
   local phase=math.floor(os.clock()*3)%sw
   put(3,sy+1,'['..string.rep('-',phase)..'|'..string.rep('-',sw-phase-1)..']',C.orange)
   -- Right panel is reserved for prioritized missions.
  end
  if eventTop<bottom-3 then
   line(1,eventTop-1,w,C.red)
   put(2,eventTop-1,'SECURITY / OPERATIONS EVENT FEED',C.white,C.red,w-3)
   local feed=events(math.min(16,bottom-eventTop-1))
   if #feed==0 then put(2,eventTop+1,'NO RECENT OPERATIONAL EVENTS',C.gray,nil,w-4) end
   for i,e in ipairs(feed) do
    local y=eventTop+i
    if y>=bottom-1 then break end
    local col=(e.cat=='SENSOR' or e.cat=='LOCKDOWN') and C.red or (e.cat=='DEFCON' and C.orange or C.lightGray)
    put(2,y,string.format('%s  %-16s %s',e.time,e.cat,e.msg),col,nil,w-4)
   end
  end
 end
 line(1,h-3,w,C.red)
 put(2,h-3,'OBLIVIO OS / SYSTEM ONLINE  NODE '..os.getComputerID(),C.white,C.red)
 put(math.max(2,w-22),h-3,'UPTIME '..elapsed(),C.white,C.red)
 local ev=events(2)
 for i=1,2 do
  local e=ev[i]
  if e then
   local col=(e.cat=='SENSOR' or e.cat=='LOCKDOWN') and C.red or (e.cat=='DEFCON' and C.orange or C.lightGray)
   put(2,h-3+i,e.time..' '..e.cat..' '..e.msg,col,nil,w-3)
  elseif i==1 then
   put(2,h-2,alarms>0 and ('ALERT: '..alarms..' SENSOR(S) TRIGGERED') or 'ALL CONFIGURED SENSORS NORMAL',alarms>0 and C.red or C.lime,nil,w-3)
  end
 end
end
local function drawCompact(w,h)
 local sensors,outputs=safeIO();local alarms=countTrue(sensors)
 local st=stats();local n=counts()
 local rows={
  {'CORE','ONLINE',C.lime},
  {'SECURITY',alarms>0 and ('ALERT '..alarms) or 'NORMAL',alarms>0 and C.red or C.lime},
  {'REPLIKAS',n.replikas or 0,C.cyan},
  {'HOSTILES',st.hostile,st.hostile>0 and C.orange or C.lime},
  {'THREATS',n.threats or 0,C.orange},
  {'INCIDENTS',(n.incidents or 0)..' / '..st.open..' OPEN',C.yellow},
  {'KORPS',n.korps or 0,C.red},
  {'KORPS SCI',n.korps_scientists or 0,C.red},
  {'MAX THREAT',st.highest..'/5',st.highest>=4 and C.red or C.lime},
  {'MISSIONS',(n.missions or 0)..' / '..st.missions..' ACT',C.lime},
  {'PROJECTS',n.projects or 0,C.cyan},
  {'EXPERIMENTS',n.experiments or 0,C.cyan},
  {'PERSONNEL',n.personnel or 0,C.white},
  {'SENSORS',#sorted(sensors),C.white},
  {'OUTPUTS',countTrue(outputs)..'/'..#sorted(outputs),C.lime},
  {'UPTIME',elapsed(),C.white}
 }
 local y=5
 for _,r in ipairs(rows) do if y>=h-1 then break end;field(1,y,w,r[1],r[2],r[3]);y=y+1 end
 line(1,h,w,C.red);put(2,h,'OBLIVIO OS / MONITOR',C.white,C.red)
end
local function draw()
 local w,h=size()
 local level=Alert.get()
 local info=Alert.levels()[level]
 local dc=info.color
 local alert=level<=2
 local flash=alert and (math.floor(os.clock())%2==0)
 mon.setBackgroundColor(C.black);mon.setTextColor(C.white);mon.clear()
 local barBg=flash and C.white or C.red
 line(1,1,w,barBg);center(1,'O B L I V I O   O S  //  CENTRAL COMMAND',C.white,barBg)
 center(2,'OBLIVIO OS 5.4  /  DEFCON '..level..' '..info.name,level>=4 and C.red or C.lightGray)
 if alert then
  local bg=flash and C.red or C.black
  line(1,3,w,bg);center(3,'*** ALERT STATUS: '..info.name..' ***',flash and C.white or C.red,bg)
 elseif w>=65 and h>=22 then
  put(2,3,'LIVE FACILITY STATUS',C.lightGray)
  put(math.max(2,w-22),3,'ID '..os.getComputerID()..'  /  READ ONLY',C.gray)
 end
 if w>=65 and h>=22 then drawLarge(w,h,dc) else drawCompact(w,h) end
end

-- OBLIVIO 6.0 / alternate display channels
local Modes=dofile('lib/display_modes.lua')
local bootAt=os.clock()
local function alternateView(mode)
 if mode=='COMMAND' then return false end
 local w,h=mon.getSize()
 local C=colors
 local tick=math.floor(os.clock()*2)
 local function line(x,y,t,fg,bg,width)
  if y<1 or y>h or x>w then return end
  x=math.max(1,x);width=math.min(width or (w-x+1),w-x+1)
  if width<1 then return end
  mon.setCursorPos(x,y);mon.setBackgroundColor(bg or C.black);mon.setTextColor(fg or C.lightGray)
  mon.write(tostring(t or ''):sub(1,width))
 end
 local function fill(x,y,width,fg,ch)
  line(x,y,string.rep(ch or ' ',math.max(0,width)),fg,C.black,width)
 end
 local function rule(y,fg)
  fill(1,y,w,fg or C.red,'-')
 end
 local function box(x,y,bw,bh,title,color)
  if bw<6 or bh<4 then return end
  line(x,y,'+'..string.rep('-',bw-2)..'+',color)
  for yy=y+1,y+bh-2 do
   line(x,yy,'|',color);line(x+bw-1,yy,'|',color)
  end
  line(x,y+bh-1,'+'..string.rep('-',bw-2)..'+',color)
  line(x+2,y,' '..title..' ',color)
 end
 local function meter(x,y,bw,n,cap,color)
  bw=math.max(1,bw)
  local filled=math.floor(bw*math.min(1,math.max(0,n/math.max(1,cap))))
  line(x,y,string.rep('#',filled)..string.rep('.',bw-filled),color)
 end
 local function count(kind)
  local ok,n=pcall(Data.count,kind)
  return ok and tonumber(n) or 0
 end
 local def=Alert.get()
 mon.setBackgroundColor(C.black);mon.clear()
 line(1,1,string.rep(' ',w),C.white,C.red)
 line(2,1,'OBLIVIO OS 6.0 // '..mode,C.white,C.red)
 line(math.max(1,w-12),1,'DEFCON '..tostring(def),C.white,C.red)
 rule(2,C.red)
 local wide=w>=55
 local cx=math.floor(w/2)
 if mode=='TACTICAL' then
  line(2,4,'TACTICAL OPERATIONS // ACTIVE SECTOR',C.red)
  if wide then
   local rw=math.min(31,math.floor(w*.38));local rh=math.min(27,h-12)
   box(2,6,rw,rh,'RADAR / SWEEP',C.red)
   local rx=2+math.floor(rw/2);local ry=6+math.floor(rh/2)
   for r=1,math.min(math.floor((rw-4)/2),math.floor((rh-4)/2)) do
    local yy=ry-r
    line(rx-r,yy,'+',C.gray);line(rx+r,yy,'+',C.gray)
    line(rx-r,ry+r,'+',C.gray);line(rx+r,ry+r,'+',C.gray)
   end
   line(rx,ry,'X',C.lime)
   local radius=math.max(2,math.min(10,math.floor((rw-5)/2)))
   local a=tick%8
   local dx=({radius,radius,0,-radius,-radius,-radius,0,radius})[a+1]
   local dy=({0,-3,-5,-3,0,3,5,3})[a+1]
   line(rx+dx,ry+dy,'*',C.orange)
   local xx=rw+4;local right=w-xx-1
   box(xx,6,right,math.min(rh,16),'OPERATIONAL STATUS',C.red)
   line(xx+2,9,'MISSIONS    '..count('missions'),C.white)
   line(xx+2,12,'THREATS     '..count('threats'),C.orange)
   line(xx+2,15,'INCIDENTS   '..count('incidents'),C.white)
   if rh>17 then
    box(xx,23,right,math.min(10,h-29),'TACTICAL SIGNAL',C.red)
    for i=1,math.min(5,h-30) do meter(xx+2,24+i,math.max(3,right-5),(tick*3+i*11)%100,100,C.orange) end
   end
  else
   line(2,6,'RADAR SCAN',C.orange)
   for i=1,9 do
    local r=(tick+i)%9
    line(2,7+i,'|'..string.rep('.',r)..'*',i==5 and C.red or C.gray)
   end
   line(2,19,'MISSIONS '..count('missions'),C.white)
   line(2,21,'THREATS '..count('threats'),C.orange)
   line(2,23,'INCIDENTS '..count('incidents'),C.white)
  end
 elseif mode=='RESEARCH' then
  line(2,4,'RESEARCH DIVISION // ANALYTICAL CORE',C.cyan)
  local vals={{'PROJECTS',count('projects')},{'EXPERIMENTS',count('experiments')},{'PERSONNEL',count('personnel')},{'SCIENTISTS',count('korps_scientists')}}
  if wide then
   local gap=2;local bw=math.floor((w-8)/2)
   for i,v in ipairs(vals) do
    local x=2+((i-1)%2)*(bw+gap);local y=7+math.floor((i-1)/2)*13
    box(x,y,bw,11,v[1],C.cyan)
    line(x+3,y+3,'REGISTERED: '..v[2],C.white)
    meter(x+3,y+6,bw-7,v[2],math.max(10,v[2]+5),C.cyan)
    line(x+3,y+8,'ANALYSIS '..string.rep('.',tick%6),C.lightBlue)
   end
   local graphY=math.min(h-8,35)
   if graphY>31 then
    line(3,graphY,'LIVE SPECTRAL ANALYSIS',C.cyan)
    for j=1,math.min(w-8,80) do
     local v=math.floor(2+2*math.sin((j+tick)/5))
     line(3+j,graphY+v,'*',C.lightBlue)
    end
   end
  else
   for i,v in ipairs(vals) do
    local y=6+(i-1)*5
    line(2,y,v[1],C.cyan)
    line(2,y+1,'TOTAL '..v[2],C.white)
    meter(2,y+2,w-4,v[2],math.max(10,v[2]+5),C.lightBlue)
   end
   line(2,28,'LAB LINK ACTIVE',C.cyan)
  end
 elseif mode=='INTELLIGENCE' then
  line(2,4,'INTELLIGENCE // SIGNAL INTERCEPT',C.orange)
  local vals={{'KORPS',count('korps')},{'REPLIKAS',count('replikas')},{'THREATS',count('threats')},{'INCIDENTS',count('incidents')}}
  if wide then
   local left=math.floor(w*.44)
   box(2,6,left,math.min(h-12,29),'THREAT REGISTRY',C.orange)
   for i,v in ipairs(vals) do
    local y=8+(i-1)*5
    line(5,y,string.format('%-13s %03d',v[1],v[2]),i==3 and C.red or C.white)
    meter(5,y+2,left-8,v[2],math.max(10,v[2]+7),C.orange)
   end
   local x=left+4;local bw=w-x-1
   box(x,6,bw,math.min(h-12,29),'CIPHER MATRIX',C.orange)
   for j=1,math.min(23,h-15) do
    local t=''
    for k=1,math.max(1,bw-4) do
     local v=(j*31+k*17+tick*7)%16
     t=t..('0123456789ABCDEF'):sub(v+1,v+1)
    end
    line(x+2,7+j,t,j%4==0 and C.red or C.gray)
   end
  else
   for i,v in ipairs(vals) do
    line(2,6+i*3,v[1],C.orange)
    line(2,7+i*3,string.format('  %03d DETECTED',v[2]),C.white)
   end
   line(2,22,'SIGNAL MATRIX',C.red)
   for j=1,math.min(6,h-25) do
    local t=''
    for k=1,w-3 do
     local v=(j*13+k*7+tick)%16
     t=t..('0123456789ABCDEF'):sub(v+1,v+1)
    end
    line(2,22+j,t,C.gray)
   end
  end
 else
  line(2,4,'SYSTEM DIAGNOSTICS // HARDWARE NODE',C.lime)
  local free=fs.getFreeSpace('/')
  local total=fs.getCapacity and fs.getCapacity('/') or nil
  local up=math.floor(os.clock())
  local vals={{'NODE ID',os.getComputerID()},{'UPTIME',up..' SEC'},{'FREE STORAGE',tostring(free)},{'CAPACITY',tostring(total or 'N/A')},{'DEFCON',def},{'DISPLAY MODE','SYSTEM'}}
  if wide then
   box(2,6,w-3,math.min(h-12,23),'SYSTEM HEALTH / READ ONLY',C.lime)
   for i,v in ipairs(vals) do
    line(5,8+i*3,string.format('%-19s %s',v[1],tostring(v[2])),i%2==0 and C.white or C.lime)
   end
   local yy=math.min(h-8,33)
   if yy>30 then
    line(3,yy,'PROCESSOR ACTIVITY // VISUAL',C.lime)
    for i=1,math.min(8,h-yy-2) do
     meter(3,yy+i,w-7,(tick*13+i*19)%100,100,C.lime)
    end
   end
  else
   for i,v in ipairs(vals) do
    line(2,6+i*3,v[1],C.lime)
    line(2,7+i*3,tostring(v[2]),C.white)
   end
   line(2,27,'SYSTEM ONLINE',C.lime)
  end
 end
 rule(h-2,mode=='RESEARCH' and C.cyan or mode=='SYSTEM' and C.lime or mode=='INTELLIGENCE' and C.orange or C.red)
 line(2,h-1,'EXTERNAL / READ ONLY',C.gray)
 line(2,h,'OBLIVIO OS 6.0 // '..string.format('%02d:%02d',math.floor(os.clock()/60)%60,math.floor(os.clock())%60),C.gray)
 return true
end
local function cinematicMonitorBoot()
 local w,h=mon.getSize()
 for i=1,4 do
  mon.setBackgroundColor(colors.black);mon.clear()
  mon.setTextColor(i%2==0 and colors.white or colors.red)
  local msg=({'OBLIVIO OS','INITIALIZING NODE','MILITARY DATA LINK','SYSTEM ONLINE'})[i]
  mon.setCursorPos(math.max(1,math.floor((w-#msg)/2)+1),math.max(1,math.floor(h/2)))
  mon.write(msg:sub(1,w))
  sleep(0.18)
 end
end
cinematicMonitorBoot()
-- DEFCON 5 / OBLIVIO BLACK SEAL PROTOCOL (DISPLAY ONLY)
-- Fictional terminal presentation; no filesystem, network or redstone effects.
local sealStart=nil
-- WICKED RISES: fictional glitch animation, monitor-only, no redstone or file operations.
local wickedStart=nil
local wickedScaled=false
local function wickedRises()
 if Alert.get()~=6 then
  wickedStart=nil
  if wickedScaled then pcall(function() mon.setTextScale(0.5) end);wickedScaled=false end
  return false
 end
 if not wickedStart then wickedStart=os.epoch('utc') end
 if not wickedScaled then pcall(function() mon.setTextScale(1) end);wickedScaled=true end
 local elapsed=(os.epoch('utc')-wickedStart)/1000
 local w,h=mon.getSize()
 local phase=math.floor(elapsed)%24
 local tick=math.floor(os.clock()*4)
 mon.setBackgroundColor(colors.black);mon.setTextColor(colors.red);mon.clear()
 local function centerText(y,s,fg,bg)
  if y<1 or y>h then return end
  s=tostring(s)
  mon.setTextColor(fg or colors.red)
  mon.setBackgroundColor(bg or colors.black)
  mon.setCursorPos(math.max(1,math.floor((w-#s)/2)+1),y)
  mon.write(s:sub(1,w))
 end
 local function moving(y,s)
  if y<1 or y>h then return end
  local x=math.max(1,1+(tick*3+y*7)%math.max(1,w-#s+1))
  mon.setCursorPos(x,y);mon.write(s:sub(1,w))
 end
 if phase<6 then
  centerText(1,'!!! SYSTEM ERROR // SIGNAL LOST !!!',colors.white,colors.red)
  centerText(math.floor(h/2)-2,'ERROR 0xW1CKED',colors.red)
  centerText(math.floor(h/2),'CORRUPTED VIDEO FEED',colors.white)
  centerText(math.floor(h/2)+2,tick%2==0 and 'RECONNECTING...' or 'ACCESS OVERRIDDEN',colors.red)
 elseif phase<15 then
  centerText(1,'W I C K E D   R I S E S',colors.white,colors.red)
  for y=3,math.max(3,h-3),math.max(3,math.floor(h/5)) do
   moving(y,(tick+y)%2==0 and 'HA HA HAHA' or 'HAHA HA HA')
  end
  if w>=36 and h>=18 then
   local letters={
    H={'#   #','#   #','#####','#   #','#   #'},
    A={' ### ','#   #','#####','#   #','#   #'},
    [' ']={'   ','   ','   ','   ','   '}
   }
   local phrase='HA HA'
   local width=30
   local start=1+(tick*2)%math.max(1,w-width)
   local top=math.max(3,math.floor(h/2)-8)
   for row=1,5 do
    local parts={}
    for i=1,#phrase do
     local ch=phrase:sub(i,i)
     parts[#parts+1]=letters[ch][row]
    end
    local line=table.concat(parts,' ')
    mon.setCursorPos(start,top+row-1)
    mon.setTextColor(colors.red)
    mon.write(line:sub(1,math.max(0,w-start+1)))
   end
  end
  local cy=math.floor(h/2)
  centerText(cy-1,'   .------.   ',colors.white)
  centerText(cy,'  |  o  o  |  ',colors.red)
  centerText(cy+1,'  |  \\__/  |  ',colors.red)
  centerText(cy+2,'   `------`   ',colors.white)
 else
  centerText(1,'OBLIVIO // WICKED RISES',colors.white,colors.red)
  local y=math.floor(h/2)
  if w>=24 then
   centerText(y,'DO YOU WANNA PLAY A GAME?',colors.red)
  else
   centerText(y-1,'DO YOU WANNA',colors.red)
   centerText(y+1,'PLAY A GAME?',colors.red)
  end
  centerText(h-2,'HA HA HAHA',colors.darkGray)
 end
 return true
end

local function simulatedLockdown()
 if Alert.get()~=5 then sealStart=nil;return false end
 if not sealStart then sealStart=os.epoch('utc') end
 local elapsed=math.max(0,math.floor((os.epoch('utc')-sealStart)/1000))
 local left=math.max(0,300-elapsed)
 local w,h=mon.getSize()
 local tick=math.floor(os.clock()*2)
 local function band(y,bg)
  if y<1 or y>h then return end
  mon.setBackgroundColor(bg);mon.setCursorPos(1,y);mon.write((' '):rep(w))
 end
 local function msg(y,s,fg,bg)
  if y<1 or y>h then return end
  s=tostring(s)
  mon.setBackgroundColor(bg or colors.black);mon.setTextColor(fg or colors.white)
  mon.setCursorPos(math.max(1,math.floor((w-#s)/2)+1),y)
  mon.write(s:sub(1,w))
 end
 local function bar(y,pct,width)
  width=math.min(width,w-4);if width<4 then return end
  local count=math.floor(width*math.max(0,math.min(1,pct)))
  msg(y,'['..string.rep('=',count)..string.rep('-',width-count)..']',colors.red)
 end
 mon.setBackgroundColor(colors.black);mon.clear()
 band(1,colors.red)
 msg(1,'OBLIVIO // BLACK SEAL',colors.white,colors.red)
 local flash=tick%2==0
 if w>=45 then
  local center=math.floor(h/2)
  msg(3,'SECURITY DIRECTIVE 001',colors.lightGray)
  msg(5,'DEFCON 5 // TOTAL CONTAINMENT',colors.red)
  band(7,colors.gray)
  msg(7,'RESTRICTED SYSTEM ACCESS',colors.white,colors.gray)
  msg(center-8,flash and 'ACCESS DENIED' or 'AUTHORIZATION REVOKED',colors.red)
  msg(center-5,'CENTRAL COMMAND HAS INITIATED BLACK SEAL',colors.white)
  msg(center-3,'ARCHIVE SANITIZATION SEQUENCE',colors.orange)
  msg(center-1,'T - '..string.format('%02d:%02d',math.floor(left/60),left%60),colors.red)
  bar(center+1,elapsed/300,math.min(46,w-8))
  local phases={'SEALING ACCESS CHANNELS','REVOKING ACTIVE CREDENTIALS','ISOLATING ARCHIVE INDEX','PURGING ENCRYPTION KEYS','FINAL CONTAINMENT STAGE'}
  local idx=math.min(5,math.floor(elapsed/60)+1)
  msg(center+4,elapsed>=300 and 'BLACK SEAL COMPLETE' or phases[idx],colors.white)
  msg(center+6,elapsed>=300 and 'ALL EXTERNAL ACCESS TERMINATED' or 'PROTOCOL EXECUTION IN PROGRESS',colors.lightGray)
  msg(h-5,'AUTHORITY: CENTRAL COMMAND // LEVEL 5',colors.red)
  msg(h-3,'RESTORATION REQUIRES DEFCON 1',colors.lightGray)
  band(h,colors.red);msg(h,'OBLIVIO // EMERGENCY SECURITY CHANNEL',colors.white,colors.red)
 else
  msg(3,'DEFCON 5',colors.red)
  msg(5,'BLACK SEAL',colors.white)
  msg(7,flash and 'ACCESS DENIED' or 'LOCKDOWN ACTIVE',colors.red)
  msg(10,'ARCHIVE SEAL',colors.orange)
  msg(12,'T-'..string.format('%02d:%02d',math.floor(left/60),left%60),colors.red)
  bar(14,elapsed/300,math.min(12,w-4))
  local labels={'SEAL CHANNEL','REVOKE ACCESS','ISOLATE INDEX','KEY SANITIZE','FINAL STAGE'}
  msg(17,elapsed>=300 and 'SEAL COMPLETE' or labels[math.min(5,math.floor(elapsed/60)+1)],colors.white)
  msg(h-5,'CENTRAL AUTH',colors.lightGray)
  msg(h-4,'LEVEL 5 ONLY',colors.red)
  msg(h-2,'RESET: DEFCON 1',colors.white)
  band(h,colors.red);msg(h,'OBLIVIO OS',colors.white,colors.red)
 end
 return true
end


-- DEFCON 2-4 / EXTERNAL MONITOR DIRECTIVES
-- Informational visualization; permissions remain enforced by lib/alert.lua.
local function defconDirective()
 local level=Alert.get()
 if level<2 or level>4 then return false end
 local w,h=mon.getSize()
 local profiles={
  [2]={name='ELEVATED',code='INFRASTRUCTURE RESTRICTED',
       note='ADMINISTRATION CLEARANCE REQUIRED',tone=colors.orange,
       steps={'SECURITY POSTURE ELEVATED','CONTROL CHANNELS MONITORED','NON-ADMIN CONTROLS SEALED'}},
  [3]={name='HIGH',code='RESEARCH READ-ONLY',
       note='ARCHIVE MODIFICATION SUSPENDED',tone=colors.yellow,
       steps={'RESEARCH CHANNELS SEALED','RECORDS / READ ONLY','CREATE AND DELETE DISABLED'}},
  [4]={name='SEVERE',code='EMERGENCY ISOLATION',
       note='ESSENTIAL SECURITY FUNCTIONS ONLY',tone=colors.red,
       steps={'NON-ESSENTIAL MODULES DISABLED','SECURITY / STATUS / LOGS ONLINE','CENTRAL AUTHORIZATION REQUIRED'}}
 }
 local p=profiles[level]
 local pulse=math.floor(os.clock()*2)%2==0
 local function line(y,text,fg,bg)
  if y<1 or y>h then return end
  text=tostring(text)
  mon.setBackgroundColor(bg or colors.black)
  mon.setTextColor(fg or colors.white)
  mon.setCursorPos(math.max(1,math.floor((w-#text)/2)+1),y)
  mon.write(text:sub(1,w))
 end
 local function band(y,bg)
  if y<1 or y>h then return end
  mon.setBackgroundColor(bg)
  mon.setCursorPos(1,y)
  mon.write(string.rep(' ',w))
 end
 mon.setBackgroundColor(colors.black);mon.clear()
 band(1,colors.red)
 line(1,'OBLIVIO // SECURITY DIRECTIVE',colors.white,colors.red)
 line(3,'DEFCON '..level..' / '..p.name,p.tone)
 local mid=math.floor(h/2)
 if w>=32 and h>=14 then
  line(5,p.code,pulse and colors.white or p.tone)
  band(7,colors.gray)
  line(7,'ACCESS CONTROL ACTIVE',colors.white,colors.gray)
  for i,t in ipairs(p.steps) do line(mid-2+i*2,t,i==1 and p.tone or colors.lightGray) end
  line(h-4,p.note,p.tone)
  line(h-2,'CENTRAL COMMAND // DEFCON '..level,colors.lightGray)
 else
  line(math.max(5,mid-1),p.code,p.tone)
  line(math.min(h-3,mid+1),p.steps[(math.floor(os.clock()/3)%#p.steps)+1],colors.lightGray)
 end
 band(h,colors.red)
 line(h,'OBLIVIO // RESTRICTED NETWORK',colors.white,colors.red)
 return true
end

local LOGIN_DISPLAY_FLAG='data/system/display_authenticated.flag'
local displayBlank=false
local function displayAllowed()
 if Alert.get()==6 then return true end
 return fs.exists(LOGIN_DISPLAY_FLAG)
end
local function secureBlank()
 if not displayBlank then
  mon.setBackgroundColor(C.black)
  mon.clear()
  displayBlank=true
 end
end
while true do
 if not displayAllowed() then
  secureBlank()
  sleep(0.2)
 else
  displayBlank=false
  local ok,err=pcall(function() if not wickedRises() and not simulatedLockdown() and not defconDirective() then local hostile=Tactical.read();local dossier=PersonnelDisplay.read();if hostile then Tactical.korps(mon,hostile) elseif dossier then PersonnelDisplay.draw(mon,dossier) elseif not alternateView(Modes.get()) then draw();Tactical.nexus(mon) end end end)
 if not ok then
  mon.setBackgroundColor(C.black);mon.setTextColor(C.red);mon.clear()
  put(1,1,'OBLIVIO // MONITOR ERROR',C.red)
  put(1,2,tostring(err),C.white,nil)
 end
 sleep(0.25)
 end
end
]====]
files['lib/access.lua']=[====[-- OBLIVIO 5.1 / operators and clearance levels (admin PIN stays in config.lua)
local Secure=dofile('lib/secure.lua')
local X={}
X.levels={[1]='RECRUIT',[2]='RESEARCHER',[3]='SECURITY',[4]='COMMAND',[5]='SUPREME'}
local PATH='data/system/operators.dat'
local ROUNDS=200
local function load()
  if not fs.exists(PATH) then return {} end
  local f=fs.open(PATH,'r');if not f then return {} end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if ok and type(t)=='table' then return t end
  return {}
end
local function save(list)
  if not fs.exists('data/system') then fs.makeDir('data/system') end
  local f=fs.open(PATH,'w');if not f then return false end
  f.write(textutils.serialize(list));f.close()
  return true
end
local function hash(pin,salt)
  local v=Secure.sha256(salt..':'..pin)
  for _=2,ROUNDS do v=Secure.sha256(v..':'..salt) end
  return v
end
local function newSalt(name)
  return Secure.sha256(tostring(os.epoch('utc'))..':'..tostring(math.random())..':'..name..':'..tostring(os.clock()))
end
function X.list()
  local out={}
  for i,o in ipairs(load()) do out[i]={name=o.name,level=o.level,created=o.created} end
  return out
end
function X.identify(pin)
  pin=tostring(pin or '')
  if pin=='' then return nil end
  for _,o in ipairs(load()) do
    if hash(pin,o.salt)==o.hash then return {name=o.name,level=o.level} end
  end
  return nil
end
function X.add(name,pin,level,adminPin)
  name=tostring(name or ''):upper():gsub('[^%w_%-]','')
  pin=tostring(pin or '')
  level=tonumber(level)
  if #name<2 or #name>16 then return false,'Callsign must be 2-16 characters' end
  if name=='ADMIN' then return false,'Callsign reserved' end
  if #pin<4 then return false,'Code needs 4+ characters' end
  if not level or level<1 or level>4 then return false,'Invalid clearance level' end
  if pin==tostring(adminPin) then return false,'Code already in use' end
  local list=load()
  if #list>=12 then return false,'Operator limit reached (12)' end
  for _,o in ipairs(list) do
    if o.name==name then return false,'Callsign already exists' end
  end
  if X.identify(pin) then return false,'Code already in use' end
  local salt=newSalt(name)
  list[#list+1]={name=name,level=level,salt=salt,hash=hash(pin,salt),created=os.date('%Y-%m-%d %H:%M:%S')}
  if not save(list) then return false,'Save failed' end
  return true
end
function X.setLevel(name,level)
  level=tonumber(level)
  if not level or level<1 or level>4 then return false end
  local list=load()
  for _,o in ipairs(list) do
    if o.name==name then o.level=level;return save(list) end
  end
  return false
end
function X.setPin(name,pin,adminPin)
  pin=tostring(pin or '')
  if #pin<4 then return false,'Code needs 4+ characters' end
  if pin==tostring(adminPin) then return false,'Code already in use' end
  local other=X.identify(pin)
  if other and other.name~=name then return false,'Code already in use' end
  local list=load()
  for _,o in ipairs(list) do
    if o.name==name then
      o.salt=newSalt(name);o.hash=hash(pin,o.salt)
      if not save(list) then return false,'Save failed' end
      return true
    end
  end
  return false,'Operator not found'
end
function X.remove(name)
  local list,keep={},{}
  list=load()
  for _,o in ipairs(list) do if o.name~=name then keep[#keep+1]=o end end
  if #keep==#list then return false end
  return save(keep)
end
return X
]====]
files['lib/alert.lua']=[====[-- OBLIVIO 6.4 / DEFCON R5 ascending state, radio alerts, lockdown, brute-force lockout
local A={}
local PATH='data/system/defcon.dat'
local levels={
  [1]={name='NORMAL',color=colors.lime},
  [2]={name='ELEVATED',color=colors.cyan},
  [3]={name='HIGH',color=colors.yellow},
  [4]={name='SEVERE',color=colors.orange},
  [5]={name='BLACK SEAL',color=colors.red},
  [6]={name='WICKED RISES',color=colors.red}
}
local SCALE_MARKER='data/system/defcon_scale_ascending_r5.flag'
local function migrateScale()
 if fs.exists(SCALE_MARKER) then return end
 if not fs.exists('data/system') then fs.makeDir('data/system') end
 if fs.exists(PATH) then
  local f=fs.open(PATH,'r')
  if not f then error('Cannot read DEFCON state; migration aborted') end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if not ok or type(t)~='table' or type(t.level)~='number' then
   error('Invalid DEFCON state; manual recovery required')
  end
  local mapping={[1]=5,[2]=4,[3]=3,[4]=2,[5]=1,[6]=6}
  if not mapping[t.level] then error('Unknown DEFCON level; migration aborted') end
  t.level=mapping[t.level]
  t.by='R5 SCALE MIGRATION / '..tostring(t.by or 'SYSTEM')
  local staged=PATH..'.r5stage'
  if fs.exists(staged) then error('Migration stage already exists') end
  local h=fs.open(staged,'w')
  if not h then error('Cannot stage DEFCON migration') end
  h.write(textutils.serialize(t));h.close()
  -- Preserve original state for manual recovery.
  local backup=PATH..'.pre_r5'
  if not fs.exists(backup) then
   local b=fs.open(backup,'w')
   if not b then error('Cannot back up DEFCON state') end
   b.write(raw);b.close()
  end
  fs.delete(PATH)
  fs.move(staged,PATH)
 end
 local marker=fs.open(SCALE_MARKER,'w')
 if not marker then error('Cannot save DEFCON scale marker') end
 marker.write('ASCENDING R5');marker.close()
end
migrateScale()
function A.levels() return levels end
local policies={
 [1]={title='NORMAL',desc='STANDARD OPERATIONS'},
 [2]={title='ELEVATED',desc='INFRASTRUCTURE: ADMIN ONLY'},
 [3]={title='HIGH',desc='RESEARCH: READ ONLY; CONTROL: DISABLED'},
 [4]={title='SEVERE',desc='STATUS / SECURITY / LOGS / DEFCON ONLY'},
 [5]={title='BLACK SEAL',desc='LOCKDOWN OUTPUTS; EMERGENCY ACCESS ONLY'},
 [6]={title='WICKED RISES',desc='ANOMALY QUARANTINE; DISPLAY OVERRIDE'}
}
function A.policy(level) return policies[level or A.get()] end
function A.allows(module,clearance)
 local level=A.get()
 if module=='DEFCON' or module=='STATUS' then return true end
 if level==6 then return false,'WICKED RISES / ANOMALY QUARANTINE' end
 if level==5 then
  if module=='SENSORS' or module=='LOGS' then return true end
  return false,'BLACK SEAL / TOTAL CONTAINMENT'
 end
 if level==4 then
  if module=='SENSORS' or module=='LOGS' then return true end
  return false,'DEFCON 4 / EMERGENCY MODULES ONLY'
 end
 if level==3 then
  if module=='PROJECTS' or module=='EXPERIMENTS' then return true end
  if module=='SENSORS' or module=='LOGS' then return true end
  return false,'DEFCON 3 / RESEARCH READ ONLY; OTHER MODULES SEALED'
 end
 if level==2 and module=='CONTROL' and (clearance or 0)<5 then
  return false,'DEFCON 2 / ADMIN CLEARANCE REQUIRED'
 end
 return true
end
local function load()
  if not fs.exists(PATH) then return nil end
  local f=fs.open(PATH,'r');if not f then return nil end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if ok and type(t)=='table' and levels[t.level] then return t end
  return nil
end
function A.get()
  local t=load()
  return t and t.level or 1
end
function A.info()
  local t=load() or {level=1}
  return t.level,levels[t.level],t.by,t.at
end
function A.set(level,who)
  level=tonumber(level)
  if not level or not levels[level] then return false end
  if not fs.exists('data/system') then fs.makeDir('data/system') end
  local f=fs.open(PATH,'w');if not f then return false end
  f.write(textutils.serialize({level=level,by=tostring(who or 'SYSTEM'),at=os.date('%Y-%m-%d %H:%M:%S')}))
  f.close()
  return true
end
function A.label()
  local l=A.get()
  return 'DEFCON '..l..' '..levels[l].name
end
local function mod(path)
  local ok,m=pcall(dofile,path)
  if ok and type(m)=='table' then return m end
  return nil
end
-- Radio alert to every Pocket / terminal on the network.
function A.announce(kind,text,level)
  if rednet and rednet.isOpen and rednet.isOpen() then
    pcall(rednet.broadcast,{action='ALERT',kind=kind,level=level,text=tostring(text)},'oblivio_v2')
  end
end
-- Single entry point for changing the alert level: saves, logs, broadcasts,
-- and engages / releases lockdown outputs (cfg.lockdown_outputs) at DEFCON 5.
function A.change(level,who)
  level=tonumber(level)
  if not level or not levels[level] then return false end
  local previous=A.get()
  if previous==level then return true end
  if not A.set(level,who) then return false end
  local Log=mod('lib/log.lua')
  if Log then Log.write('DEFCON','Level '..previous..' -> '..level..' by '..tostring(who)) end
  A.announce('DEFCON','DEFCON '..level..' '..levels[level].name..' / '..tostring(who),level)
  local cfg=mod('config.lua')
  if cfg and type(cfg.lockdown_outputs)=='table' and type(cfg.outputs)=='table' then
    local engage=level==5
    local release=previous==5 and level==1 and cfg.lockdown_release~=false
    if engage or release then
      local Control=mod('lib/control.lua')
      if Control then
        for _,name in ipairs(cfg.lockdown_outputs) do pcall(Control.set,cfg.outputs,name,engage) end
        if Log then Log.write('LOCKDOWN',(engage and 'ENGAGED' or 'RELEASED')..' ('..#cfg.lockdown_outputs..' outputs)') end
      end
    end
  end
  return true
end
-- Lockout: 3 failures, then 30s doubling up to 5 minutes (in memory, per key).
local fails={}
function A.locked(key)
  local e=fails[key]
  if e and e.untilT and os.clock()<e.untilT then return true,math.ceil(e.untilT-os.clock()) end
  return false,0
end
function A.fail(key)
  local e=fails[key] or {n=0}
  e.n=e.n+1
  if e.n>=3 then e.untilT=os.clock()+math.min(300,30*2^(e.n-3)) end
  fails[key]=e
  return e.n
end
function A.clear(key) fails[key]=nil end
return A
]====]
files['lib/control.lua']=[====[local Control = {}

function Control.set(outputs, name, value)
    local item = outputs[name]
    if not item then return false, "Unknown output" end
    local side = item.side
    if not redstone then return false, "Redstone API unavailable" end
    redstone.setOutput(side, value == true)
    return true, name .. " set to " .. (value and "ON" or "OFF")
end

function Control.toggle(outputs, name)
    local item = outputs[name]
    if not item then return false, "Unknown output" end
    local current = redstone.getOutput(item.side)
    if item.mode == "pulse" then
        redstone.setOutput(item.side, true)
        sleep(item.duration or 1)
        redstone.setOutput(item.side, false)
        return true, name .. " pulse sent"
    end
    redstone.setOutput(item.side, not current)
    return true, name .. " is now " .. (not current and "ON" or "OFF")
end

function Control.readSensors(sensors)
    local result = {}
    for name, item in pairs(sensors) do
        local state = redstone.getInput(item.side)
        if item.active_high == false then state = not state end
        result[name] = state
    end
    return result
end

function Control.outputStatus(outputs)
    local result = {}
    for name, item in pairs(outputs) do
        result[name] = redstone.getOutput(item.side)
    end
    return result
end

return Control
]====]
files['lib/data.lua']=[====[-- OBLIVIO 5.1 / records: audit trail, trash recovery, export / import, missions
local Log = dofile("lib/log.lua")
local Data = {}
local order={"projects","experiments","missions","personnel","replikas","threats","incidents","korps","korps_scientists"}
local allowed={}
for _,k in ipairs(order) do allowed[k]=true end
local codes={projects="PRJ",experiments="EXP",missions="MSN",personnel="PER",replikas="RPL",threats="THR",incidents="INC",korps="KRP",korps_scientists="KSC"}
-- Longest names first so "korps_scientists" is never mistaken for "korps".
local byLength={}
for _,k in ipairs(order) do byLength[#byLength+1]=k end
table.sort(byLength,function(a,b) return #a>#b end)
local function directory(kind)
  assert(allowed[kind],"Invalid record category")
  return "data/"..kind
end
function Data.kinds() return order end
function Data.code(kind) return codes[kind] or "???" end
function Data.init()
  local dirs={"data","data/archives","data/logs","data/system"}
  for _,k in ipairs(order) do dirs[#dirs+1]="data/"..k end
  for _,p in ipairs(dirs) do
    if not fs.exists(p) then fs.makeDir(p) end
  end
end
local function load(path)
  if not fs.exists(path) then return nil end
  local f=fs.open(path,"r")
  if not f then return nil end
  local s=f.readAll(); f.close()
  local ok,v=pcall(textutils.unserialize,s)
  if ok and type(v)=="table" then return v end
  return nil
end
local function save(path,v)
  local f=fs.open(path,"w")
  if not f then return false end
  f.write(textutils.serialize(v)); f.close()
  return true
end
local function short(v)
  if type(v)=="table" then v=textutils.serialize(v) end
  local s=tostring(v==nil and "" or v)
  s=s:gsub("%s+"," ")
  if #s>28 then s=s:sub(1,25).."..." end
  return s
end
local ignored={id=true,created=true,updated=true}
local function diff(old,new)
  local parts,seen={},{}
  for k,v in pairs(new) do
    seen[k]=true
    if not ignored[k] and short(old[k])~=short(v) then
      parts[#parts+1]=tostring(k)..": "..short(old[k]).." > "..short(v)
    end
  end
  for k,v in pairs(old) do
    if not seen[k] and not ignored[k] then parts[#parts+1]=tostring(k)..": "..short(v).." > [REMOVED]" end
  end
  table.sort(parts)
  return parts
end
function Data.list(kind)
  Data.init()
  local result={}
  local dir=directory(kind)
  for _,file in ipairs(fs.list(dir)) do
    if file:match("%.dat$") then
      local item=load(dir.."/"..file)
      if item then result[#result+1]=item end
    end
  end
  table.sort(result,function(a,b) return tostring(a.name or ""):lower()<tostring(b.name or ""):lower() end)
  return result
end
function Data.count(kind)
  Data.init()
  local n=0
  for _,file in ipairs(fs.list(directory(kind))) do
    if file:match("%.dat$") then n=n+1 end
  end
  return n
end
function Data.create(kind,item)
  Data.init()
  local dir=directory(kind)
  local id=tostring(os.epoch("utc")).."-"..tostring(math.random(1000,9999))
  while fs.exists(dir.."/"..id..".dat") do id=id.."x" end
  item.id=id
  item.created=os.date("%Y-%m-%d %H:%M:%S")
  item.updated=item.created
  local ok=save(dir.."/"..id..".dat",item)
  if ok then Log.write("AUDIT","CREATE "..kind.." "..id.." | "..short(item.name or item.codename)) end
  return ok,id
end
function Data.read(kind,id)
  Data.init()
  if not tostring(id):match("^[%w%-]+$") then return nil end
  return load(directory(kind).."/"..id..".dat")
end
function Data.update(kind,id,item)
  Data.init()
  local old=Data.read(kind,id)
  if not old then return false end
  item.id=old.id
  item.created=old.created
  item.updated=os.date("%Y-%m-%d %H:%M:%S")
  local ok=save(directory(kind).."/"..id..".dat",item)
  if ok then
    local parts=diff(old,item)
    local text=#parts>0 and table.concat(parts,"; ") or "no field changes"
    if #text>170 then text=text:sub(1,167).."..." end
    Log.write("AUDIT","UPDATE "..kind.." "..id.." | "..text)
  end
  return ok
end
-- Deleted files go to data/archives/deleted_<kind>_<id>.dat (recoverable).
function Data.delete(kind,id)
  local item=Data.read(kind,id)
  if not item then return false end
  local src=directory(kind).."/"..id..".dat"
  local dst="data/archives/deleted_"..kind.."_"..id..".dat"
  if fs.exists(dst) then fs.delete(dst) end
  local ok=pcall(fs.move,src,dst)
  if not ok and fs.exists(src) then fs.delete(src) end
  Log.write("AUDIT","DELETE "..kind.." "..id.." | "..short(item.name or item.codename))
  return true
end
function Data.trash()
  local out={}
  if not fs.exists("data/archives") then return out end
  for _,file in ipairs(fs.list("data/archives")) do
    local rest=file:match("^deleted_(.+)%.dat$")
    if rest then
      for _,kind in ipairs(byLength) do
        local prefix=kind.."_"
        if rest:sub(1,#prefix)==prefix then
          local item=load("data/archives/"..file)
          out[#out+1]={file=file,kind=kind,id=rest:sub(#prefix+1),
            name=item and tostring(item.name or item.codename or "UNNAMED") or "UNREADABLE"}
          break
        end
      end
    end
  end
  table.sort(out,function(a,b) return a.name:lower()<b.name:lower() end)
  return out
end
local function trashPath(kind,id)
  if not allowed[kind] or not tostring(id):match("^[%w%-]+$") then return nil end
  return "data/archives/deleted_"..kind.."_"..id..".dat"
end
function Data.restore(kind,id)
  local src=trashPath(kind,id)
  if not src or not fs.exists(src) then return false end
  local dst=directory(kind).."/"..id..".dat"
  if fs.exists(dst) then return false end
  fs.move(src,dst)
  Log.write("AUDIT","RESTORE "..kind.." "..id)
  return true
end
function Data.purge(kind,id)
  local src=trashPath(kind,id)
  if not src or not fs.exists(src) then return false end
  fs.delete(src)
  Log.write("AUDIT","PURGE "..kind.." "..id)
  return true
end
function Data.export(kind)
  local list=Data.list(kind)
  local path="data/archives/export_"..kind.."_"..os.date("%Y%m%d_%H%M%S")..".dat"
  if not save(path,{kind=kind,version=1,records=list}) then return nil end
  Log.write("AUDIT","EXPORT "..kind.." ("..#list.." records)")
  return path,#list
end
function Data.exports()
  local out={}
  if not fs.exists("data/archives") then return out end
  for _,file in ipairs(fs.list("data/archives")) do
    if file:match("^export_[%w_%.%-]+%.dat$") then out[#out+1]="data/archives/"..file end
  end
  table.sort(out)
  return out
end
function Data.import(path)
  if type(path)~="string" or not path:match("^data/archives/export_[%w_%.%-]+%.dat$") then return nil,"Invalid path" end
  local t=load(path)
  if not t or not allowed[t.kind] or type(t.records)~="table" then return nil,"Invalid export file" end
  local n=0
  for _,r in ipairs(t.records) do
    if type(r)=="table" then
      r.id=nil
      if Data.create(t.kind,r) then n=n+1 end
    end
  end
  Log.write("AUDIT","IMPORT "..t.kind.." ("..n.." records)")
  return n,t.kind
end
local searchKeys={"name","codename","model","serial","faction","alignment","status","location","type","division","department","id","notes","description","objective","team","commander"}
function Data.search(query,kinds)
  query=tostring(query or ""):lower()
  local out={}
  for _,kind in ipairs(kinds or order) do
    for _,r in ipairs(Data.list(kind)) do
      local parts={}
      for _,key in ipairs(searchKeys) do
        if r[key]~=nil then parts[#parts+1]=tostring(r[key]) end
      end
      if query=="" or table.concat(parts," "):lower():find(query,1,true) then
        out[#out+1]={kind=kind,record=r}
      end
    end
  end
  return out
end
return Data
]====]
files['lib/datacore_client.lua']=[====[-- OBLIVIO DATA CORE CLIENT 1.0 / CENTRAL 40
-- Archive-only integration. No automatic migration or deletion.
local M={}
local SERVER=49
local PROTO='oblivio_archive_v1'
local TOKEN_FILE='datacore_client_auth.cfg'
local MAX=16000
local function readFile(p)
 local h=fs.open(p,'r');if not h then return nil end
 local x=h.readAll();h.close();return x
end
local function checksum(s)
 local n=0
 for i=1,#s do n=(n*31+s:byte(i))%2147483647 end
 return n
end
local function openModems()
 for _,p in ipairs(peripheral.getNames()) do
  if peripheral.hasType(p,'modem') then
   local ok,wireless=pcall(peripheral.call,p,'isWireless')
   if ok and wireless then rednet.open(p) end
  end
 end
end
local function token()
 local t=readFile(TOKEN_FILE)
 if t then t=t:gsub('%s+$','') end
 return t
end
local function query(op,args,secured)
 openModems()
 local t=token()
 if secured and (not t or #t<12) then return nil,'PAIRING TOKEN NOT CONFIGURED' end
 local nonce=tostring(os.epoch('utc'))..'-'..tostring(math.random(1000,9999))
 local req={protocol=PROTO,op=op,token=t,request_id=nonce}
 for k,v in pairs(args or {}) do req[k]=v end
 local sent=rednet.send(SERVER,req,PROTO)
 if not sent then return nil,'REDNET NOT AVAILABLE' end
 local deadline=os.startTimer(4)
 while true do
  local e,a,b,c=os.pullEvent()
  if e=='rednet_message' and a==SERVER and c==PROTO and type(b)=='table' and b.request_id==nonce then
   if b.ok then return b end
   return nil,tostring(b.error or 'SERVER REJECTED REQUEST')
  elseif e=='timer' and a==deadline then return nil,'TIMEOUT: SERVER 49 OFFLINE' end
 end
end
local function show(lines)
 term.setBackgroundColor(colors.black);term.setTextColor(colors.white);term.clear()
 term.setCursorPos(1,1);term.setBackgroundColor(colors.red);term.clearLine()
 term.setCursorPos(2,1);term.write('OBLIVIO // DATA CORE')
 term.setBackgroundColor(colors.black)
 for i,l in ipairs(lines) do
  local w,h=term.getSize()
  if i+2<h-1 then
   term.setCursorPos(2,i+2)
   term.setTextColor(i==1 and colors.yellow or colors.lightGray)
   term.write(tostring(l):sub(1,w-3))
  end
 end
 local _,h=term.getSize()
 term.setCursorPos(2,h);term.setTextColor(colors.gray);term.write('ENTER TO RETURN')
 read()
end
local function prompt(label)
 term.setBackgroundColor(colors.black);term.setTextColor(colors.white);term.clear()
 term.setCursorPos(2,2);print('OBLIVIO DATA CORE // '..label)
 term.setCursorPos(2,5);write('> ')
 return read()
end
local function pair()
 local t=prompt('PAIR TOKEN (LOCAL ONLY)')
 if not t or not t:match('^[0-9a-f]+$') or #t~=32 then
  return show({'INVALID TOKEN','Use the 32-character token from ID 49.'})
 end
 local h=fs.open(TOKEN_FILE,'w')
 if not h then return show({'CANNOT SAVE TOKEN'}) end
 h.write(t);h.close()
 local result,err=query('status',nil,true)
 if not result then return show({'TOKEN SAVED LOCALLY','Connection check: '..tostring(err)}) end
 show({'PAIRING SUCCESSFUL','SERVER: 49','DRIVES: '..result.drives})
end
local function status()
 local r,err=query('status',nil,true)
 if not r then return show({'STATUS FAILED',err}) end
 show({'SERVER ID 49 / ONLINE','DRIVES: '..r.drives,
 'CAPACITY: '..math.floor(r.capacity/1024)..' KiB',
 'FREE: '..math.floor(r.free/1024)..' KiB','ARCHIVES: '..r.files})
end
local function archives()
 local page=1
 while true do
  local r,err=query('list',{page=page},true)
  if not r then return show({'LIST FAILED',err}) end
  local lines={'ARCHIVES / PAGE '..page,'TOTAL: '..r.total}
  for _,item in ipairs(r.files or {}) do
   lines[#lines+1]=tostring(item.key)..'  ('..item.bytes..' B)'
   if #lines>=15 then break end
  end
  show(lines)
  if (r.total or 0)<=page*250 then return end
  local v=prompt('NEXT PAGE? Y/N')
  if v:lower()~='y' then return end
  page=page+1
 end
end
local function safeKey(k)
 return type(k)=='string' and #k>=1 and #k<=64 and k:match('^[%w_%.%-]+$') and not k:find('..',1,true)
end
local function upload()
 local p=prompt('LOCAL FILE PATH')
 if not p or p=='' or not (p=='data' or p:sub(1,5)=='data/') then
  return show({'ONLY FILES INSIDE data/ ARE ALLOWED'})
 end
 if not fs.exists(p) or fs.isDir(p) then return show({'FILE NOT FOUND'}) end
 local size=fs.getSize(p)
 if size>MAX then return show({'FILE TOO LARGE','MAXIMUM 16000 BYTES PER ARCHIVE'}) end
 local data=readFile(p)
 if not data then return show({'CANNOT READ LOCAL FILE'}) end
 local k=prompt('NEW ARCHIVE KEY (UNIQUE)')
 if not safeKey(k) then return show({'INVALID ARCHIVE KEY'}) end
 local confirm=prompt('TYPE UPLOAD TO SEND')
 if confirm~='UPLOAD' then return show({'CANCELLED'}) end
 local r,err=query('put',{key=k,data=data},true)
 if not r then return show({'UPLOAD FAILED',err}) end
 if r.checksum~=checksum(data) then return show({'CHECKSUM MISMATCH - VERIFY ARCHIVE'}) end
 show({'UPLOAD VERIFIED','KEY: '..k,'BYTES: '..#data,'DISK: '..tostring(r.drive),
 'LOCAL SOURCE PRESERVED'})
end
local function download()
 local k=prompt('ARCHIVE KEY TO RETRIEVE')
 if not safeKey(k) then return show({'INVALID ARCHIVE KEY'}) end
 local r,err=query('get',{key=k},true)
 if not r then return show({'DOWNLOAD FAILED',err}) end
 if type(r.data)~='string' or r.checksum~=checksum(r.data) then
  return show({'CHECKSUM MISMATCH','NOTHING WRITTEN'})
 end
 if not fs.exists('datacore_retrieved') then fs.makeDir('datacore_retrieved') end
 local dest=fs.combine('datacore_retrieved',k..'.dat')
 if fs.exists(dest) then return show({'FILE EXISTS - REFUSING OVERWRITE',dest}) end
 local h=fs.open(dest,'w')
 if not h then return show({'INSUFFICIENT LOCAL SPACE','NOTHING WRITTEN'}) end
 local ok=pcall(function() h.write(r.data) end);h.close()
 if not ok or readFile(dest)~=r.data then
  if fs.exists(dest) then fs.delete(dest) end
  return show({'LOCAL VERIFICATION FAILED'})
 end
 show({'RETRIEVED AND VERIFIED',dest,'BYTES: '..#r.data,
 'ORIGINAL ARCHIVE UNCHANGED'})
end
-- OBLIVIO 6.3 / TACTICAL ARCHIVE CONSOLE
local function drawConsole(selected,online,info,notice)
 local UI=dofile('lib/ui.lua')
 local w,h=term.getSize()
 UI.header('DATA CORE / REMOTE ARCHIVES','SECURE STORAGE // NODE 49')
 local function center(y,s,c)
  if y>0 and y<h-1 then UI.center(y,s,c) end
 end
 center(5,'[ ARCHIVE NETWORK CONTROL ]',colors.red)
 local state=online==true and 'LINK VERIFIED' or (online==false and 'LINK UNAVAILABLE' or 'LINK NOT TESTED')
 center(6,'NODE 49  |  '..state,online==true and colors.lime or colors.yellow)
 if info then
  center(7,'DRIVES '..tostring(info.drives or '?')..'  /  ARCHIVES '..tostring(info.files or '?'),colors.lightGray)
  center(8,'FREE '..tostring(math.floor((tonumber(info.free) or 0)/1024))..' KiB',colors.gray)
 else
  center(7,'SECURE REDNET / MANUAL ARCHIVE OPERATIONS',colors.gray)
 end
 local entries={
  'CONNECTION TEST',
  'PAIR AUTHENTICATION TOKEN',
  'STORAGE STATUS',
  'ARCHIVE DIRECTORY',
  'UPLOAD FILE FROM data/',
  'RETRIEVE VERIFIED ARCHIVE',
  'RETURN TO ADMINISTRATION'
 }
 local start=10
 local count=math.max(1,h-start-4)
 local offset=math.max(1,math.min(selected-math.floor(count/2),#entries-count+1))
 for row=1,count do
  local i=offset+row-1
  if i>#entries then break end
  local y=start+row-1
  local active=i==selected
  term.setBackgroundColor(active and colors.red or colors.black)
  term.setTextColor(active and colors.white or colors.lightGray)
  term.setCursorPos(3,y)
  local line=(active and '> ' or '  ')..string.format('%02d  %s',i,entries[i])
  term.write(line:sub(1,math.max(1,w-4)))
  term.setBackgroundColor(colors.black)
 end
 if notice then center(h-3,tostring(notice):sub(1,w-2),colors.yellow)
 else center(h-3,'SELECTED '..selected..' / '..#entries,colors.yellow) end
 UI.footer('W/S/A/D MOVE | ENTER SELECT | Q/ESC BACK')
end
function M.menu()
 if os.getComputerID()~=40 then return show({'CENTRAL ID 40 ONLY'}) end
 math.randomseed(os.epoch('utc'))
 local selected,online,info,notice=1,nil,nil,nil
 local actions={
  function()
   local r,err=query('ping',nil,false)
   online=r~=nil
   notice=r and 'NODE 49 RESPONDING' or tostring(err)
   show(r and {'DATA CORE ONLINE','ID: '..tostring(r.id),'DRIVES: '..tostring(r.drives)} or {'CONNECTION FAILED',tostring(err)})
  end,
  function() pair() end,
  function()
   local r,err=query('status',nil,true)
   online=r~=nil
   if r then info=r end
   if not r then show({'STATUS FAILED',tostring(err)})
   else show({'SERVER ID 49 / ONLINE','DRIVES: '..tostring(r.drives),'CAPACITY: '..math.floor((tonumber(r.capacity) or 0)/1024)..' KiB','FREE: '..math.floor((tonumber(r.free) or 0)/1024)..' KiB','ARCHIVES: '..tostring(r.files)}) end
  end,
  function() archives() end,
  function() upload() end,
  function() download() end
 }
 while true do
  drawConsole(selected,online,info,notice)
  local event,k=os.pullEvent()
  if event=='key' then
   if k==keys.up or k==keys.left then selected=selected==1 and 7 or selected-1
   elseif k==keys.down or k==keys.right then selected=selected==7 and 1 or selected+1
   elseif k==keys.enter or k==keys.numPadEnter or k==keys.space then
    if selected==7 then return end
    actions[selected]()
   elseif k==keys.escape then return end
  elseif event=='char' then
   k=k:lower()
   if k=='w' or k=='a' then selected=selected==1 and 7 or selected-1
   elseif k=='s' or k=='d' then selected=selected==7 and 1 or selected+1
   elseif k=='q' or k=='0' then return
   elseif k:match('^[1-7]$') then
    selected=tonumber(k)
    if selected==7 then return end
    actions[selected]()
   end
  elseif event=='term_resize' then notice=nil end
 end
end
return M
]====]
files['lib/display_modes.lua']=[====[-- OBLIVIO 6.0 display mode controller. Never changes classified data.
local M={}
local path='data/display_mode.txt'
M.modes={'COMMAND','TACTICAL','RESEARCH','INTELLIGENCE','SYSTEM'}
function M.get()
 if not fs.exists(path) then return 'COMMAND' end
 local f=fs.open(path,'r');if not f then return 'COMMAND' end
 local s=f.readLine();f.close()
 for _,v in ipairs(M.modes) do if s==v then return v end end
 return 'COMMAND'
end
function M.set(s)
 for _,v in ipairs(M.modes) do
  if s==v then
   if not fs.exists('data') then fs.makeDir('data') end
   local f=fs.open(path,'w');if not f then return false end
   f.writeLine(s);f.close();return true
  end
 end
 return false
end
return M
]====]
files['lib/displays.lua']=[====[-- OBLIVIO 3.9 / dynamic independent monitor discovery
local M={}
local function monitors()
 local out={}
 for _,name in ipairs(peripheral.getNames()) do
  if peripheral.getType(name)=='monitor' then
   local ok,w,h=pcall(peripheral.call,name,'getSize')
   if ok and type(w)=='number' and type(h)=='number' then
    out[#out+1]={name=name,w=w,h=h,area=w*h}
   end
  end
 end
 table.sort(out,function(a,b)
  if a.area~=b.area then return a.area>b.area end
  return a.name<b.name
 end)
 return out
end
function M.resolve()
 local list=monitors()
 local primary=nil
 -- Preserve the original main monitor if it still exists.
 for _,m in ipairs(list) do if m.name=='top' then primary=m.name;break end end
 if not primary and list[1] then primary=list[1].name end
 local secondary=nil
 for _,m in ipairs(list) do
  if m.name~=primary then secondary=m.name;break end
 end
 return primary,secondary,list
end
function M.get(which)
 local primary,secondary=M.resolve()
 local name=which=='secondary' and secondary or primary
 if not name then return nil,nil end
 local ok,device=pcall(peripheral.wrap,name)
 if not ok then return nil,nil end
 return device,name
end
return M
]====]
files['lib/intelligence.lua']=[====[-- OBLIVIO 3.0: RPG intelligence, Replika dossiers, threat and incident archives.
local UI=dofile('lib/ui.lua')
local Data=dofile('lib/data.lua')
local Log=dofile('lib/log.lua')
local Secure=dofile('lib/secure.lua')
local M={}
-- Each archive has its own schema, sections and visual identity.
-- Old fields are retained so existing records remain readable and editable.
local categories={
 {id='replikas',label='REPLIKA DOSSIERS',code='RPL',accent=colors.cyan,sections={
  {'IDENTITY',{{'name','CODENAME / NAME'},{'model','MODEL / TYPE'},{'serial','SERIAL / UNIT ID'},{'faction','FACTION'},{'alignment','RELATION (ALLY / NEUTRAL / HOSTILE)'}}},
  {'TACTICAL PROFILE',{{'threat','THREAT LEVEL (0-5)'},{'abilities','ABILITIES / TRAITS'},{'behavior','BEHAVIOR'},{'weaknesses','WEAKNESSES'},{'equipment','EQUIPMENT / ARMAMENT'}}},
  {'FIELD INTELLIGENCE',{{'location','LAST KNOWN LOCATION'},{'status','STATUS'},{'last_contact','LAST CONTACT'},{'handler','ASSIGNED RESEARCHER'},{'notes','INTELLIGENCE NOTES'}}}
 }},
 {id='threats',label='THREAT REGISTRY',code='THR',accent=colors.orange,sections={
  {'THREAT IDENTIFICATION',{{'name','THREAT NAME'},{'type','TYPE / CATEGORY'},{'faction','FACTION'},{'alignment','RELATION (ALLY / NEUTRAL / HOSTILE)'}}},
  {'RISK ASSESSMENT',{{'threat','THREAT LEVEL (0-5)'},{'impact','POTENTIAL IMPACT'},{'scope','AREA OF EFFECT'},{'capabilities','KNOWN CAPABILITIES'},{'vulnerabilities','COUNTERMEASURES / WEAKNESSES'}}},
  {'CONTAINMENT PROTOCOL',{{'protocol','RESPONSE PROTOCOL'},{'location','LAST KNOWN LOCATION'},{'status','STATUS'},{'commander','RESPONSIBLE OFFICER'},{'notes','NOTES'}}}
 }},
 {id='incidents',label='CRITICAL INCIDENTS',code='INC',accent=colors.yellow,sections={
  {'EVENT REPORT',{{'name','INCIDENT TITLE'},{'type','EVENT TYPE'},{'event_time','DATE / TIME'},{'location','LOCATION'},{'reported_by','REPORTED BY'}}},
  {'IMPACT & RESPONSE',{{'threat','THREAT LEVEL (0-5)'},{'impact','IMPACT'},{'casualties','CASUALTIES / LOSSES'},{'protocol','RESPONSE / CONTAINMENT'},{'units','UNITS DEPLOYED'}}},
  {'AFTER-ACTION REVIEW',{{'status','STATUS'},{'cause','SUSPECTED CAUSE'},{'resolution','RESOLUTION'},{'notes','AFTER-ACTION REPORT'}}}
 }}
}
-- KORPS enemy organization and scientist intelligence archives
local korpsCategories={
 {id='korps',label='KORPS / ENEMY ORGANIZATION',code='KRP',accent=colors.red,sections={
  {'ORGANIZATION PROFILE',{{'name','ORGANIZATION / DIVISION'},{'codename','KNOWN DESIGNATION'},{'leader','LEADERSHIP'},{'objective','KNOWN OBJECTIVES'},{'status','OPERATIONAL STATUS'}}},
  {'HOSTILE CAPABILITIES',{{'threat','THREAT LEVEL (0-5)'},{'resources','RESOURCES / EQUIPMENT'},{'technology','KNOWN TECHNOLOGY'},{'facilities','FACILITIES / BASES'},{'operations','KNOWN OPERATIONS'}}},
  {'INTELLIGENCE REPORT',{{'location','LAST KNOWN LOCATION'},{'last_contact','LAST SIGHTING'},{'weaknesses','KNOWN VULNERABILITIES'},{'protocol','RESPONSE PROTOCOL'},{'notes','INTELLIGENCE NOTES'}}}
 }},
 {id='korps_scientists',label='KORPS / SCIENTIST THREATS',code='KSC',accent=colors.red,sections={
  {'IDENTITY / AFFILIATION',{{'name','SCIENTIST NAME'},{'codename','ALIAS / CODENAME'},{'rank','POSITION / RANK'},{'division','KORPS DIVISION'},{'status','CURRENT STATUS'}}},
  {'RESEARCH / THREAT',{{'threat','THREAT LEVEL (0-5)'},{'specialty','RESEARCH SPECIALTY'},{'projects','KNOWN PROJECTS'},{'experiments','KNOWN EXPERIMENTS'},{'capabilities','THREAT CAPABILITIES'}}},
  {'FIELD DOSSIER',{{'location','LAST KNOWN LOCATION'},{'last_contact','LAST SIGHTING'},{'associates','KNOWN ASSOCIATES'},{'protocol','RESPONSE / CONTAINMENT'},{'notes','FIELD INTELLIGENCE NOTES'}}}
 }}
}
for _,cat in ipairs(korpsCategories) do categories[#categories+1]=cat end
for _,cat in ipairs(categories) do
 cat.fields={}
 for _,section in ipairs(cat.sections) do
  for _,field in ipairs(section[2]) do cat.fields[#cat.fields+1]=field end
 end
end
local levels={
 [0]={'00 / NONE',colors.lime},[1]={'01 / LOW',colors.green},
 [2]={'02 / GUARDED',colors.cyan},[3]={'03 / HIGH',colors.yellow},
 [4]={'04 / SEVERE',colors.orange},[5]={'05 / CRITICAL',colors.red}}
local unlocked=false
local function pause(msg)
  UI.block({{text=msg,color=colors.lightGray}},'INTELLIGENCE / MESSAGE')
end
-- Context-aware TAB suggestions for classified dossier fields.
-- CC:Tweaked read() invokes completion with the current input and expects suffixes.
local suggestions={
 korps_branch={'COMBATENTES','MAGIOLOGOS','EXPLORADORES','MAQUINARIOS'},
 role={'COMANDANTE','CO.COMANDANTE','CIENTISTA','COMBATENTE','MAGIOLOGO','EXPLORADOR','MAQUINARIO'},
 department={'SPECIAL OPERATIONS','BLACK OPS','HUNTER DIVISION','EXECUTION DIVISION','SEARCH & TERMINATION','SHADOW OPERATIONS','TACTICAL ENFORCEMENT','COMBAT OPERATIONS','TACTICAL RESPONSE','RECONNAISSANCE','INTELLIGENCE','COUNTERINTELLIGENCE','INFILTRATION','SURVEILLANCE','SECURITY','FACILITY SECURITY','CONTAINMENT','DETENTION','INTERROGATION','CAPTURE & RECOVERY','TARGET ACQUISITION','SEARCH & RESCUE','EXTRACTION','COMMAND','HIGH COMMAND','STRATEGIC OPERATIONS','SCIENCE','RESEARCH','EXPERIMENTAL DIVISION','ADVANCED RESEARCH','MAGIOLOGY','ARCANE RESEARCH','ANOMALOUS STUDIES','BIOENGINEERING','GENETICS','CYBERNETICS','ROBOTICS','ARTIFICIAL INTELLIGENCE','ENGINEERING','MECHANICAL ENGINEERING','SYSTEMS ENGINEERING','MAINTENANCE','LOGISTICS','SUPPLY','MEDICAL','FIELD MEDICINE','PSYCHOLOGICAL RESEARCH','FORENSICS','CHEMICAL RESEARCH','PHYSICS','ENERGY RESEARCH','ARCHIVES','DATA ANALYSIS','COMMUNICATIONS','DIPLOMACY','EXPLORATION','FIELD RESEARCH','TECHNOLOGY DEVELOPMENT','WEAPONS RESEARCH','RISK ASSESSMENT','INTERNAL AFFAIRS','PERSONNEL','ADMINISTRATION','TRAINING','REPLIKA DEVELOPMENT','REPLIKA OPERATIONS','KORPS INTELLIGENCE'},
 rank={'EXECUTIONER','HUNTER','TRACKER','FIELD OPERATIVE','BLACK OPS AGENT','SPECIAL OPERATIONS OFFICER','TACTICAL COMMANDER','SQUAD LEADER','COMBAT SPECIALIST','RECON SPECIALIST','INFILTRATOR','INTELLIGENCE OFFICER','INTERROGATOR','DETENTION OFFICER','CAPTURE SPECIALIST','EXTRACTION SPECIALIST','ASSASSIN','COMMANDER','CO-COMMANDER','DIRECTOR','DEPARTMENT CHIEF','SCIENTIST','LEAD SCIENTIST','RESEARCHER','SENIOR RESEARCHER','MAGIOLOGIST','ARCANE ANALYST','BIOENGINEER','CYBERNETICS ENGINEER','MECHANICAL ENGINEER','ROBOTICS ENGINEER','TECHNICIAN','FIELD MEDIC','MEDICAL OFFICER','FORENSIC ANALYST','DATA ANALYST','SECURITY OFFICER','GUARD','REPLIKA HANDLER','REPLIKA OPERATOR','EXPLORER','NAVIGATOR','LOGISTICS OFFICER','SYSTEM ADMINISTRATOR','ARCHIVIST','RECRUIT'},
 division={'SPECIAL OPERATIONS','BLACK OPS','HUNTER DIVISION','EXECUTION DIVISION','SEARCH & TERMINATION','SHADOW OPERATIONS','TACTICAL ENFORCEMENT','COMBAT OPERATIONS','TACTICAL RESPONSE','RECONNAISSANCE','INTELLIGENCE','COUNTERINTELLIGENCE','INFILTRATION','SURVEILLANCE','SECURITY','FACILITY SECURITY','CONTAINMENT','DETENTION','INTERROGATION','CAPTURE & RECOVERY','TARGET ACQUISITION','SEARCH & RESCUE','EXTRACTION','COMMAND','HIGH COMMAND','STRATEGIC OPERATIONS','SCIENCE','RESEARCH','EXPERIMENTAL DIVISION','ADVANCED RESEARCH','MAGIOLOGY','ARCANE RESEARCH','ANOMALOUS STUDIES','BIOENGINEERING','GENETICS','CYBERNETICS','ROBOTICS','ARTIFICIAL INTELLIGENCE','ENGINEERING','MECHANICAL ENGINEERING','SYSTEMS ENGINEERING','MAINTENANCE','LOGISTICS','SUPPLY','MEDICAL','FIELD MEDICINE','PSYCHOLOGICAL RESEARCH','FORENSICS','CHEMICAL RESEARCH','PHYSICS','ENERGY RESEARCH','ARCHIVES','DATA ANALYSIS','COMMUNICATIONS','DIPLOMACY','EXPLORATION','FIELD RESEARCH','TECHNOLOGY DEVELOPMENT','WEAPONS RESEARCH','RISK ASSESSMENT','INTERNAL AFFAIRS','PERSONNEL','ADMINISTRATION','TRAINING','REPLIKA DEVELOPMENT','REPLIKA OPERATIONS','KORPS INTELLIGENCE'},
 specialty={'MAGIOLOGY','BIOENGINEERING','CYBERNETICS','ROBOTICS','ARCANE RESEARCH','GENETICS','WEAPONS RESEARCH','ENERGY RESEARCH','ANOMALOUS STUDIES'},
 alignment={'ALLY','NEUTRAL','HOSTILE','UNKNOWN','FRIENDLY','UNAFFILIATED'},
 threat={'0','1','2','3','4','5'},
 behavior={'AGGRESSIVE','PASSIVE','HOSTILE','FRIENDLY','UNPREDICTABLE','DEFENSIVE','MANIPULATIVE','CAUTIOUS','COOPERATIVE','EVASIVE','PROTECTIVE','CALCULATING','UNKNOWN'},
 status={'ACTIVE','INACTIVE','MISSING','UNKNOWN','UNDER INVESTIGATION','CONTAINED','DECEASED','CAPTURED','MONITORED','RESOLVED','OPEN','CLOSED'},
 type={'ANOMALY','REPLIKA','ORGANIZATION','CREATURE','TECHNOLOGICAL','BIOLOGICAL','PARANORMAL','SECURITY BREACH','CONTAINMENT FAILURE','HOSTILE CONTACT'},
 impact={'MINIMAL','LOCALIZED','MODERATE','SEVERE','CATASTROPHIC','UNKNOWN'},
 protocol={'OBSERVE','MONITOR','NEGOTIATE','ISOLATE','EVACUATE','CONTAIN','LOCKDOWN','QUARANTINE','ESCALATE TO COMMAND','UNKNOWN'},
 model={'UNKNOWN','STANDARD','COMBAT','RESEARCH','SECURITY','PROTOTYPE'},
 location={'UNKNOWN','CENTRAL FACILITY','RESEARCH WING','SECURITY SECTOR','CONTAINMENT ZONE','EXTERNAL TERRITORY'},
 faction={'OBLIVIO','INDEPENDENT','UNKNOWN','UNAFFILIATED'},
 abilities={'UNKNOWN','ENHANCED STRENGTH','HIGH MOBILITY','TACTICAL INTELLIGENCE','REGENERATION','STEALTH','REMOTE CONTROL'}
}
local function completionFor(cat,key)
  local values={}
  local seen={}
  local function add(v)
    if type(v)~='string' or v=='' then return end
    local norm=v:lower()
    if not seen[norm] then seen[norm]=true;values[#values+1]=v end
  end
  for _,v in ipairs(suggestions[key] or {}) do add(v) end
  -- Existing records supply vocabulary as well as the built-in options.
  for _,r in ipairs(Data.list(cat.id)) do add(r[key]) end
  table.sort(values,function(a,b)return a:lower()<b:lower() end)
  return function(input)
    local results={}
    local lower=input:lower()
    for _,v in ipairs(values) do
      if v:lower():sub(1,#lower)==lower and #v>#input then
        results[#results+1]=v:sub(#input+1)
      end
    end
    return results
  end
end
local function prompt(label,old,complete)
  term.setBackgroundColor(colors.black);term.setTextColor(colors.lightGray)
  print('');write(label..(old~=nil and (' ['..tostring(old)..']') or '')..': ')
  term.setTextColor(colors.white)
  local value=read(nil,nil,complete)
  if value=='' and old~=nil then return old end
  return value
end
local function login()
  if unlocked then return true end
  if not Secure.configured() then
    UI.header('CLASSIFIED VAULT / FIRST SETUP')
    print('Create a password (8+ characters).')
    print('WARNING: Files are NOT encrypted at rest.')
    write('NEW PASSWORD: ');local a=read('*')
    write('CONFIRM PASSWORD: ');local b=read('*')
    if a~=b then pause('Passwords do not match');return false end
    local ok,err=Secure.setup(a)
    if not ok then pause(err);return false end
    Log.write('VAULT','Classified vault initialized')
  end
  for i=1,3 do
    UI.header('CLASSIFIED VAULT / AUTHENTICATION')
    print('ATTEMPT '..i..' / 3')
    write('PASSWORD: ')
    local entered=read('*')
    if Secure.verify(entered) then
      unlocked=true;Log.write('VAULT','Local vault unlocked');return true
    end
    Log.write('VAULT','Failed local vault authentication')
    if i<3 then sleep(i*2) end
  end
  Log.write('VAULT','WICKED RISES triggered after three failed vault passwords')
  local Alert=dofile('lib/alert.lua')
  local changed=Alert.change(6,'VAULT SECURITY / 3 FAILED PASSWORDS')
  if not fs.exists('data/system') then fs.makeDir('data/system') end
  local flag=fs.open('data/system/wicked_login_reboot.flag','w')
  if flag then flag.write('VAULT LOCK / REBOOT REQUIRED');flag.close() end
  if fs.exists('data/system/display_authenticated.flag') then
    fs.delete('data/system/display_authenticated.flag')
  end
  if not changed then Log.write('VAULT','WARNING: DEFCON 6 activation failed') end
  return false
end
local function levelInfo(v)
  local n=tonumber(v)
  return levels[n] or {'UNCLASSIFIED',colors.gray}
end
-- OBLIVIO 3.3: clean one-field-at-a-time dossier editor.
-- All changes are staged in memory until SAVE DOSSIER is confirmed.
local function editForm(cat,old)
  local record={}
  if old then for k,v in pairs(old) do record[k]=v end end
  local index=1
  local total=#cat.fields
  local function cut(text,limit)
    text=tostring(text or '')
    if #text>limit then return text:sub(1,math.max(1,limit-3))..'...' end
    return text
  end
  local function fieldPrompt(i)
    local field=cat.fields[i]
    local w,h=term.getSize()
    UI.header((old and 'EDIT' or 'NEW')..' / '..cat.code..' FILE')
    local usable=math.max(12,w-4)
    local function at(y,text,color)
      if y>h-2 then return end
      term.setBackgroundColor(colors.black)
      term.setTextColor(color or colors.lightGray)
      term.setCursorPos(3,y)
      term.write(cut(text,usable))
    end
    at(5,'FIELD '..string.format('%02d',i)..' / '..string.format('%02d',total),colors.yellow)
    at(7,cut(field[2],usable),colors.white)
    if record[field[1]]~=nil and tostring(record[field[1]])~='' then
      at(9,'CURRENT: '..cut(record[field[1]],math.max(4,usable-9)),colors.gray)
    else
      at(9,'CURRENT: [EMPTY]',colors.gray)
    end
    at(11,'NEW VALUE:',colors.yellow)
    at(h-5,'TAB COMPLETE | ENTER NEXT | F2 ACTIONS',colors.lightGray)
    at(h-4,'F2: A/D SELECT BACK / EXIT',colors.yellow)
    UI.footer('DOSSIER EDITOR  //  UNSAVED')
    term.setBackgroundColor(colors.black)
    term.setTextColor(colors.white)
    term.setCursorPos(3,12)
    -- CC:Tweaked's read() owns TAB completion. F2 opens an independent
    -- action chooser, so typing A or D in names never triggers navigation.
    local complete=completionFor(cat,field[1])
    -- Standard read() with completion preserves native TAB behavior.
    -- F2 is intercepted through a temporary event pull wrapper, and the
    -- regular read editor handles all other keyboard/paste events.
    local nativePull=os.pullEvent
    local action=nil
    os.pullEvent=function(filter)
      while true do
        local ev={nativePull()}
        if ev[1]=='key' and ev[2]==keys.f2 then
          term.setCursorBlink(false)
          local selected=1
          while true do
            term.setCursorPos(3,h-3)
            term.setBackgroundColor(colors.black)
            term.write((' '):rep(math.max(1,w-4)))
            term.setCursorPos(3,h-3)
            term.setTextColor(selected==1 and colors.yellow or colors.gray)
            term.write(selected==1 and '[ BACK ]' or '  BACK  ')
            term.setTextColor(selected==2 and colors.red or colors.gray)
            term.write(selected==2 and '  [ EXIT ]' or '    EXIT  ')
            local e,k=nativePull()
            if e=='char' then
              if k:lower()=='a' then selected=1 elseif k:lower()=='d' then selected=2 end
            elseif e=='key' then
              if k==keys.left then selected=1
              elseif k==keys.right then selected=2
              elseif k==keys.enter or k==keys.numPadEnter then
                action=selected==1 and ':back' or ':cancel'
                -- Signal read() to finish with the current buffer, then
                -- override the returned result below.
                term.setCursorPos(3,h-3)
                term.setTextColor(colors.black)
                term.write((' '):rep(math.max(1,w-4)))
                error('OBLIVIO_F2_ACTION',0)
              elseif k==keys.escape or k==keys.f2 then break end
            end
          end
          at(h-4,'F2: A/D SELECT BACK / EXIT',colors.yellow)
          -- Native read() resumes with its existing input buffer.
        elseif not filter or ev[1]==filter then
          return table.unpack(ev)
        end
      end
    end
    local ok,value=pcall(read,nil,nil,complete)
    os.pullEvent=nativePull
    term.setCursorBlink(false)
    if action then return action end
    if not ok then error(value,0) end
    if value=='' and record[field[1]]~=nil then return record[field[1]] end
    return value
  end
  while true do
    if index<=total then
      local field=cat.fields[index]
      local value=fieldPrompt(index)
      local command=tostring(value):lower()
      if command==':cancel' then return nil end
      if command==':back' then
        index=math.max(1,index-1)
      elseif field[1]=='threat' and (not tonumber(value) or tonumber(value)<0 or tonumber(value)>5 or tonumber(value)%1~=0) then
        pause('THREAT LEVEL MUST BE 0 TO 5')
      else
        record[field[1]]=value
        index=index+1
      end
    else
      local w=term.getSize()
      local options={}
      local preview=math.max(6,math.min(18,w-28))
      for _,field in ipairs(cat.fields) do
        local value=tostring(record[field[1]] or '')
        local label=cut(field[2],math.max(12,w-preview-11))
        options[#options+1]=label..' : '..cut(value=='' and '[EMPTY]' or value,preview)
      end
      options[#options+1]='SAVE DOSSIER / CONFIRM'
      options[#options+1]='CANCEL / DISCARD'
      local choice=UI.menu('REVIEW '..cat.code..' / EDIT FIELDS',options)
      if not choice or choice==#options then return nil end
      if choice==#options-1 then
        if tostring(record.name or ''):match('^%s*$') then
          pause('NAME REQUIRED / EDIT FIRST FIELD')
          index=1
        else
          return record
        end
      else
        index=choice
      end
    end
  end
end
-- OBLIVIO 3.5: category-specific, left-aligned, paged intelligence files.
-- Empty fields are grouped into a short pending-data list, not wasted rows.
local function details(cat,r)
  local w,h=term.getSize()
  local lv=levelInfo(r.threat)
  local pages={}
  local maxW=math.max(12,w-6)
  local function wrap(text)
    text=tostring(text or '')
    local out={}
    repeat
      if #text<=maxW then out[#out+1]=text;break end
      local part=text:sub(1,maxW)
      local cut=part:match('^.*() ') or maxW
      if cut<math.floor(maxW/2) then cut=maxW end
      out[#out+1]=text:sub(1,cut):gsub('%s+$','')
      text=text:sub(cut+1):gsub('^%s+','')
    until text==''
    return out
  end
  local function addLine(page,value,color)
    for _,part in ipairs(wrap(value)) do
      page[#page+1]={text=part,color=color or colors.lightGray}
    end
  end
  local cover={}
  addLine(cover,'[ '..cat.code..' / CLASSIFIED FILE ]',cat.accent)
  addLine(cover,tostring(r.name or 'UNNAMED'),colors.white)
  addLine(cover,'THREAT: '..lv[1],lv[2])
  addLine(cover,'STATUS: '..tostring(r.status or 'NOT REPORTED'),colors.yellow)
  addLine(cover,'RELATION: '..tostring(r.alignment or 'UNCLASSIFIED'),colors.lightGray)
  addLine(cover,'FILE ID: '..tostring(r.id or '-'),colors.gray)
  addLine(cover,'UPDATED: '..tostring(r.updated or '-'),colors.gray)
  pages[#pages+1]={title='FILE OVERVIEW',lines=cover}
  for _,section in ipairs(cat.sections) do
    local lines={}
    local missing={}
    for _,field in ipairs(section[2]) do
      local value=tostring(r[field[1]] or '')
      if value:match('%S') then
        addLine(lines,field[2],cat.accent)
        addLine(lines,'  '..value,colors.white)
        lines[#lines+1]={text=' ',color=colors.gray}
      else
        missing[#missing+1]=field[2]
      end
    end
    if #missing>0 then
      addLine(lines,'NOT DOCUMENTED ('..#missing..')',colors.yellow)
      for _,name in ipairs(missing) do addLine(lines,'- '..name,colors.gray) end
    end
    if #lines==0 then addLine(lines,'NO INTELLIGENCE RECORDED',colors.gray) end
    pages[#pages+1]={title=section[1],lines=lines}
  end
  local page=1
  local scroll=1
  while true do
    local current=pages[page]
    UI.header(cat.code..' / '..current.title)
    local firstY=5
    local capacity=math.max(3,h-firstY-3)
    local maxScroll=math.max(1,#current.lines-capacity+1)
    scroll=math.min(scroll,maxScroll)
    for i=scroll,math.min(#current.lines,scroll+capacity-1) do
      local item=current.lines[i]
      term.setBackgroundColor(colors.black)
      term.setTextColor(item.color)
      term.setCursorPos(4,firstY+i-scroll)
      term.write(item.text:sub(1,maxW))
    end
    local hint='PAGE '..page..'/'..#pages..' | A/D PAGE | W/S SCROLL | Q EXIT'
    UI.footer(hint)
    local event,key=os.pullEvent()
    if event=='key' then
      if key==keys.escape then return
      elseif key==keys.right or key==keys.enter or key==keys.space then
        if page<#pages then page=page+1;scroll=1 else return end
      elseif key==keys.left then page=math.max(1,page-1);scroll=1
      elseif key==keys.up then scroll=math.max(1,scroll-1)
      elseif key==keys.down then scroll=math.min(maxScroll,scroll+1) end
    elseif event=='char' then
      key=key:lower()
      if key=='q' then return
      elseif key=='d' then page=math.min(#pages,page+1);scroll=1
      elseif key=='a' then page=math.max(1,page-1);scroll=1
      elseif key=='w' then scroll=math.max(1,scroll-1)
      elseif key=='s' then scroll=math.min(maxScroll,scroll+1) end
    end
  end
end
-- OBLIVIO 3.4: searchable intelligence registry, clean fixed layout.
local function searchPrompt(cat)
  local w,h=term.getSize()
  UI.header('INTELLIGENCE / SEARCH')
  local function line(y,text,color)
    if y<5 or y>=h-2 then return end
    term.setBackgroundColor(colors.black)
    term.setTextColor(color or colors.lightGray)
    term.setCursorPos(3,y)
    term.write(tostring(text):sub(1,math.max(1,w-4)))
  end
  line(5,cat.label,colors.red)
  line(7,'SEARCH DATABASE',colors.yellow)
  line(8,'Name, model, faction, ID or status',colors.lightGray)
  line(10,'QUERY:',colors.white)
  line(13,'Leave blank to display every record.',colors.gray)
  line(14,'Type :back to return to the menu.',colors.gray)
  UI.footer('ENTER SEARCH  |  :back RETURN')
  term.setCursorPos(3,11)
  term.setTextColor(colors.white)
  local q=read()
  if q:lower()==':back' or q:lower()==':cancel' then return nil end
  return q:lower()
end
local function choose(cat)
  local query=searchPrompt(cat)
  if query==nil then return nil end
  local filter='ALL'
  while true do
    local matches={}
    for _,r in ipairs(Data.list(cat.id)) do
      local pieces={r.name,r.model,r.type,r.faction,r.alignment,r.status,r.location,r.id}
      local hay={}
      for _,v in ipairs(pieces) do hay[#hay+1]=tostring(v or '') end
      local relationship=tostring(r.alignment or ''):upper()
      local accepted=(filter=='ALL' or relationship==filter)
      if accepted and (query=='' or table.concat(hay,' '):lower():find(query,1,true)) then
        matches[#matches+1]=r
      end
    end
    table.sort(matches,function(a,b)
      return tostring(a.name or ''):lower()<tostring(b.name or ''):lower()
    end)
    local w=term.getSize()
    local options={}
    for _,r in ipairs(matches) do
      local level=levelInfo(r.threat)[1]
      local short=level:match('^%d%d') or '--'
      local label=tostring(r.name or 'UNKNOWN')
      local available=math.max(7,w-18)
      if #label>available then label=label:sub(1,available-3)..'...' end
      options[#options+1]=label..'  [LV '..short..']'
    end
    local filterIndex=#options+1
    options[#options+1]='FILTER: '..filter
    local searchIndex=#options+1
    options[#options+1]='CHANGE SEARCH QUERY'
    local backIndex=#options+1
    options[#options+1]='RETURN'
    local title=cat.label..' / '..#matches..' FOUND'
    local selected=UI.menu(title,options)
    if not selected or selected==backIndex then return nil end
    if selected==filterIndex then
      local n=UI.menu('RELATIONSHIP FILTER',{'ALL','ALLY','NEUTRAL','HOSTILE','UNKNOWN','RETURN'})
      if n and n<=5 then filter=({'ALL','ALLY','NEUTRAL','HOSTILE','UNKNOWN'})[n] end
    elseif selected==searchIndex then
      query=searchPrompt(cat)
      if query==nil then return nil end
    elseif matches[selected] then
      return matches[selected]
    end
  end
end
local function actions(cat,r)
  while r do
    local n=UI.menu(cat.code..' / '..tostring(r.name),{'VIEW DOSSIER','EDIT DOSSIER','DELETE DOSSIER','RETURN'})
    if not n or n==4 then return end
    if n==1 then Log.write('CUSTODY','Opened '..tostring(cat.id)..' '..tostring(r.id)..' '..tostring(r.name));details(cat,r)
    elseif n==2 then
      local new=editForm(cat,r)
      if not new then pause('EDIT CANCELLED - NO CHANGES')
      elseif new.name=='' then pause('NAME IS REQUIRED')
      elseif Data.update(cat.id,r.id,new) then
        Log.write('INTEL','Updated '..cat.id..' '..r.id)
        r=Data.read(cat.id,r.id);pause('DOSSIER UPDATED')
      else pause('SAVE FAILED') end
    elseif n==3 then
      UI.header('DELETE / CONFIRMATION')
      print('Delete '..tostring(r.name)..'?')
      write('Type DELETE: ')
      if read()=='DELETE' then
        if Data.delete(cat.id,r.id) then
          Log.write('INTEL','Deleted '..cat.id..' '..r.id)
          pause('DOSSIER DELETED');return
        end
        pause('DELETE FAILED')
      end
    end
  end
end
local function categoryMenu(cat)
  while true do
    local n=UI.menu(cat.label,{'REGISTER DOSSIER','SEARCH / VIEW / EDIT','LIST ALL','RETURN'})
    if not n or n==4 then return end
    if n==1 then
      local r=editForm(cat)
      if not r then pause('REGISTRATION CANCELLED')
      elseif r.name=='' then pause('NAME IS REQUIRED')
      else
        local ok,id=Data.create(cat.id,r)
        if ok then Log.write('INTEL','Created '..cat.id..' '..id) end
        pause(ok and ('FILE SAVED: '..id) or 'SAVE FAILED')
      end
    elseif n==2 then local r=choose(cat);if r then actions(cat,r) end
    elseif n==3 then
      local all=Data.list(cat.id)
      local lines={{text='FILES: '..#all,color=colors.red}}
      for _,r in ipairs(all) do
        local lv=levelInfo(r.threat)
        lines[#lines+1]={text=tostring(r.name or 'UNKNOWN')..' | '..lv[1],color=lv[2]}
      end
      if #all==0 then lines[#lines+1]={text='NO RECORDS'} end
      UI.block(lines,cat.label..' / INDEX')
    end
  end
end
local function threatSummary()
  local counts={0,0,0,0,0,0}
  for _,cat in ipairs(categories) do
    for _,r in ipairs(Data.list(cat.id)) do
      local n=tonumber(r.threat)
      if n and n>=0 and n<=5 and n%1==0 then counts[n+1]=counts[n+1]+1 end
    end
  end
  local lines={{text='CLASSIFIED INTELLIGENCE SUMMARY',color=colors.red}}
  for n=0,5 do lines[#lines+1]={text=levels[n][1]..' : '..counts[n+1],color=levels[n][2]} end
  UI.block(lines,'THREAT ASSESSMENT')
end
local function passwordMenu()
  UI.header('CHANGE VAULT PASSWORD')
  write('CURRENT PASSWORD: ');local old=read('*')
  write('NEW PASSWORD (8+): ');local new=read('*')
  write('CONFIRM NEW: ');local confirm=read('*')
  if new~=confirm then pause('PASSWORDS DO NOT MATCH');return end
  local ok,err=Secure.change(old,new)
  if ok then Log.write('VAULT','Vault password changed') end
  pause(ok and 'PASSWORD UPDATED' or tostring(err))
end
function M.unlock() return login() end
-- KORPS hierarchy is stored in the existing archive kinds, preserving
-- old dossiers and Pocket/central compatibility (no database migration).
local replikaCategory=categories[1]
local function branchCategory(base,extra,label,code)
  local c={id=base.id,label=label,code=code,accent=colors.red,sections={}}
  for _,section in ipairs(base.sections) do
    local fields={}
    for _,f in ipairs(section[2]) do fields[#fields+1]=f end
    c.sections[#c.sections+1]={section[1],fields}
  end
  c.sections[#c.sections+1]={'KORPS ASSIGNMENT',extra}
  c.fields={}
  for _,section in ipairs(c.sections) do
    for _,f in ipairs(section[2]) do c.fields[#c.fields+1]=f end
  end
  return c
end
local commandCat=branchCategory(korpsCategories[1],{{'role','POSITION / RANK'}},'KORPS / HIGH COMMAND','KCM')
local replikaCat=branchCategory(replikaCategory,{{'korps_branch','KORPS UNIT CATEGORY'}},'KORPS / REPLIKA FORCES','KRL')
local branches={'COMBATENTES','MAGIOLOGOS','EXPLORADORES','MAQUINARIOS'}
local function classifiedList(cat,predicate)
  local out={}
  for _,r in ipairs(Data.list(cat.id)) do
    if predicate(r) then out[#out+1]=r end
  end
  table.sort(out,function(a,b)return tostring(a.name or ''):lower()<tostring(b.name or ''):lower() end)
  return out
end
local function filteredMenu(cat,title,predicate,defaults)
  while true do
    local items=classifiedList(cat,predicate)
    local n=UI.menu(title..' / '..#items..' FILES',{
      'REGISTER NEW DOSSIER','OPEN / EDIT DOSSIER','LIST FILES','RETURN'})
    if not n or n==4 then return end
    if n==1 then
      local r=editForm(cat)
      if not r then pause('REGISTRATION CANCELLED')
      elseif tostring(r.name or ''):match('^%s*$') then pause('NAME IS REQUIRED')
      else
        for k,v in pairs(defaults or {}) do r[k]=v end
        local ok,id=Data.create(cat.id,r)
        if ok then Log.write('INTEL','Created '..cat.id..' '..tostring(id)) end
        pause(ok and ('FILE SAVED: '..tostring(id)) or 'SAVE FAILED')
      end
    elseif n==2 then
      if #items==0 then pause('NO FILES REGISTERED')
      else
        local labels={}
        for _,r in ipairs(items) do
          labels[#labels+1]=tostring(r.name or 'UNKNOWN')..' [LV '..tostring(r.threat or '-')..']'
        end
        labels[#labels+1]='RETURN'
        local selected=UI.menu(title..' / TARGET INDEX',labels)
        if selected and selected<=#items then actions(cat,items[selected]) end
      end
    elseif n==3 then
      local lines={{text='REGISTERED FILES: '..#items,color=colors.red}}
      for _,r in ipairs(items) do
        lines[#lines+1]={text=tostring(r.name or 'UNKNOWN')..' | LV '..tostring(r.threat or '-'),color=colors.lightGray}
      end
      UI.block(lines,title)
    end
  end
end
local function commandMenu(role)
  filteredMenu(commandCat,'KORPS / '..role,function(r)
    return tostring(r.role or ''):upper()==role
  end,{role=role})
end
local function replikaMenu(branch)
  filteredMenu(replikaCat,'KORPS / '..branch,function(r)
    local affiliation=tostring(r.faction or ''):upper()
    local group=tostring(r.korps_branch or ''):upper()
    return affiliation=='KORPS' and group==branch
  end,{faction='KORPS',alignment='HOSTILE',korps_branch=branch})
end
local function replikaBranches()
  while true do
    local labels={}
    for _,b in ipairs(branches) do
      local n=#classifiedList(replikaCat,function(r)
        return tostring(r.faction or ''):upper()=='KORPS'
          and tostring(r.korps_branch or ''):upper()==b
      end)
      labels[#labels+1]=b..'  ('..n..')'
    end
    labels[#labels+1]='RETURN'
    local n=UI.menu('KORPS / REPLIKA DIVISIONS',labels)
    if not n or n==#labels then return end
    replikaMenu(branches[n])
  end
end
local function korpsAssessment()
  local lines={{text='KORPS / COMMAND INTELLIGENCE',color=colors.red}}
  local groups={
    {'COMANDANTE',commandCat.id,function(r)return tostring(r.role or ''):upper()=='COMANDANTE' end},
    {'CO.COMANDANTE',commandCat.id,function(r)return tostring(r.role or ''):upper()=='CO.COMANDANTE' end},
    {'CIENTISTAS','korps_scientists',function()return true end}
  }
  for _,b in ipairs(branches) do
    groups[#groups+1]={b,'replikas',function(r)
      return tostring(r.faction or ''):upper()=='KORPS' and tostring(r.korps_branch or ''):upper()==b
    end}
  end
  for _,g in ipairs(groups) do
    local count,high=0,0
    for _,r in ipairs(Data.list(g[2])) do
      if g[3](r) then count=count+1;high=math.max(high,tonumber(r.threat) or 0) end
    end
    lines[#lines+1]={text=g[1]..': '..count..'  |  MAX LV '..math.min(5,math.floor(high)),color=colors.lightGray}
  end
  UI.block(lines,'KORPS / THREAT ASSESSMENT')
end
function M.korpsMenu()
  if not login() then return end
  while true do
    local n=UI.menu('KORPS / HOSTILE INTELLIGENCE',{
      'HIGH COMMAND / COMANDANTE',
      'HIGH COMMAND / CO.COMANDANTE',
      'SCIENTISTS / RESEARCH DIVISION',
      'REPLIKA FORCES / 4 DIVISIONS',
      'ORGANIZATION / INSTALLATIONS',
      'THREAT ASSESSMENT',
      'RETURN TO CENTRAL COMMAND'
    })
    if not n or n==7 then return end
    if n==1 then commandMenu('COMANDANTE')
    elseif n==2 then commandMenu('CO.COMANDANTE')
    elseif n==3 then categoryMenu(korpsCategories[2])
    elseif n==4 then replikaBranches()
    elseif n==5 then categoryMenu(korpsCategories[1])
    elseif n==6 then korpsAssessment() end
  end
end
function M.menu()
  if not login() then return end
  while true do
    local n=UI.menu('CLASSIFIED INTELLIGENCE',{
      'REPLIKA DOSSIERS','THREAT REGISTRY','CRITICAL INCIDENTS',
      'THREAT ASSESSMENT','CHANGE VAULT PASSWORD','LOCK VAULT / RETURN'
    })
    if not n or n==6 then unlocked=false;Log.write('VAULT','Vault locked');return end
    if n<=3 then categoryMenu(categories[n])
    elseif n==4 then threatSummary()
    elseif n==5 then passwordMenu() end
  end
end
return M
]====]
files['lib/links.lua']=[====[-- OBLIVIO 5.1 / relations between files (Replika <-> faction <-> incident ...)
local L={}
local PATH='data/system/links.dat'
local function load()
  if not fs.exists(PATH) then return {} end
  local f=fs.open(PATH,'r');if not f then return {} end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if ok and type(t)=='table' then return t end
  return {}
end
local function save(list)
  if not fs.exists('data/system') then fs.makeDir('data/system') end
  local f=fs.open(PATH,'w');if not f then return false end
  f.write(textutils.serialize(list));f.close()
  return true
end
function L.forRecord(kind,id)
  local out={}
  for i,l in ipairs(load()) do
    if l.a_kind==kind and l.a_id==id then
      out[#out+1]={index=i,kind=l.b_kind,id=l.b_id,label=l.label,dir='>'}
    elseif l.b_kind==kind and l.b_id==id then
      out[#out+1]={index=i,kind=l.a_kind,id=l.a_id,label=l.label,dir='<'}
    end
  end
  return out
end
function L.add(ak,aid,bk,bid,label)
  if ak==bk and aid==bid then return false,'Cannot link a file to itself' end
  local list=load()
  for _,l in ipairs(list) do
    if (l.a_kind==ak and l.a_id==aid and l.b_kind==bk and l.b_id==bid) or
       (l.a_kind==bk and l.a_id==bid and l.b_kind==ak and l.b_id==aid) then
      return false,'Files are already linked'
    end
  end
  if #list>=500 then return false,'Link limit reached (500)' end
  list[#list+1]={a_kind=ak,a_id=aid,b_kind=bk,b_id=bid,
    label=tostring(label~=nil and label~='' and label or 'RELATED'):sub(1,30),
    created=os.date('%Y-%m-%d %H:%M:%S')}
  return save(list),nil
end
function L.remove(index)
  local list=load()
  if not list[index] then return false end
  table.remove(list,index)
  return save(list)
end
function L.purge(kind,id)
  local list,keep={},{}
  list=load()
  for _,l in ipairs(list) do
    if not ((l.a_kind==kind and l.a_id==id) or (l.b_kind==kind and l.b_id==id)) then keep[#keep+1]=l end
  end
  return save(keep)
end
return L
]====]
files['lib/log.lua']=[====[-- OBLIVIO 5.1 / event log with operator attribution and rotation
local Log = {}
local PATH = "data/logs/events.log"
local ACTOR = "data/system/actor.dat"
local MAX_SIZE = 64000

local function ensure()
    for _, p in ipairs({ "data", "data/logs", "data/archives", "data/system" }) do
        if not fs.exists(p) then fs.makeDir(p) end
    end
end

local function rotate()
    if fs.exists(PATH) and fs.getSize(PATH) > MAX_SIZE then
        local old = "data/archives/events_prev.log"
        if fs.exists(old) then fs.delete(old) end
        pcall(fs.move, PATH, old)
    end
end

-- The "actor" is whoever is operating right now (shown as @NAME on each line).
function Log.setActor(name)
    ensure()
    if name == nil then
        if fs.exists(ACTOR) then fs.delete(ACTOR) end
        return
    end
    local f = fs.open(ACTOR, "w")
    if f then f.write(tostring(name)); f.close() end
end

function Log.getActor()
    if not fs.exists(ACTOR) then return nil end
    local f = fs.open(ACTOR, "r")
    if not f then return nil end
    local s = f.readAll()
    f.close()
    if s == "" then return nil end
    return s
end

-- Runs fn with a temporary actor (used for Pocket / remote operations).
function Log.withActor(name, fn, ...)
    local old = Log.getActor()
    Log.setActor(name)
    local res = table.pack(pcall(fn, ...))
    Log.setActor(old)
    if not res[1] then error(res[2], 0) end
    return table.unpack(res, 2, res.n)
end

function Log.write(category, message)
    ensure()
    rotate()
    local actor = Log.getActor()
    local f = fs.open(PATH, "a")
    if f then
        f.writeLine(os.date("%Y-%m-%d %H:%M:%S") .. " | " ..
            tostring(category) .. " | " .. tostring(message) ..
            (actor and (" @" .. actor) or ""))
        f.close()
    end
end

function Log.readLast(maxLines)
    ensure()
    maxLines = maxLines or 12
    if not fs.exists(PATH) then return {} end
    local f = fs.open(PATH, "r")
    if not f then return {} end
    local lines = {}
    while true do
        local line = f.readLine()
        if not line then break end
        lines[#lines + 1] = line
    end
    f.close()
    local out = {}
    for i = math.max(1, #lines - maxLines + 1), #lines do
        out[#out + 1] = lines[i]
    end
    return out
end

return Log
]====]
files['lib/net.lua']=[====[local Net = {}
local PROTOCOL = "oblivio_v2"

function Net.openAll()
    local opened = {}
    for _, name in ipairs(peripheral.getNames()) do
        if peripheral.getType(name) == "modem" then
            local ok = pcall(rednet.open, name)
            if ok then table.insert(opened, name) end
        end
    end
    return opened
end

function Net.send(target, message)
    message.protocol = PROTOCOL
    rednet.send(target, message, PROTOCOL)
end

function Net.broadcast(message)
    message.protocol = PROTOCOL
    rednet.broadcast(message, PROTOCOL)
end

function Net.receive(timeout)
    local sender, message = rednet.receive(PROTOCOL, timeout)
    if type(message) == "table" then return sender, message end
    return sender, nil
end

function Net.protocol()
    return PROTOCOL
end

return Net
]====]
files['lib/peripherals.lua']=[====[local P = {}

function P.list()
    local result = {}
    for _, name in ipairs(peripheral.getNames()) do
        local types = peripheral.getType(name)
        result[#result + 1] = {
            name = name,
            type = type(types) == "table" and table.concat(types, ",") or tostring(types)
        }
    end
    return result
end

function P.inventories()
    local result = {}
    for _, name in ipairs(peripheral.getNames()) do
        local wrapped = peripheral.wrap(name)
        if wrapped and type(wrapped.list) == "function" then
            local ok, items = pcall(wrapped.list)
            if ok and type(items) == "table" then
                local count = 0
                for _, item in pairs(items) do count = count + (item.count or 0) end
                result[#result + 1] = { name = name, slots = #items, itemCount = count }
            end
        end
    end
    return result
end

return P
]====]
files['lib/personnel_display.lua']=[====[-- OBLIVIO R12 / TACTICAL PERSONNEL INTELLIGENCE
local X={}
local path='data/system/personnel_display.dat'
local C=colors
local function put(m,x,y,t,fg,bg)
 local w,h=m.getSize()
 if y<1 or y>h or x>w then return end
 t=tostring(t or ''):sub(1,math.max(0,w-x+1))
 if #t==0 then return end
 m.setCursorPos(math.max(1,x),y)
 m.setTextColor(fg or C.white);m.setBackgroundColor(bg or C.black);m.write(t)
end
local function fill(m,x,y,n,c)
 if n>0 then put(m,x,y,string.rep(' ',n),C.white,c) end
end
local function rule(m,x,y,n,c,ch)
 put(m,x,y,string.rep(ch or '-',math.max(0,n)),c)
end
local function text(v,alt)
 if v==nil or tostring(v)=='' then return alt or 'NOT RECORDED' end
 return tostring(v)
end
local function clock()
 return text(os.date and os.date('%H:%M:%S'),'--:--:--')
end
function X.publish(r)
 if not fs.exists('data/system') then fs.makeDir('data/system') end
 local f=fs.open(path,'w')
 if f then f.write(textutils.serialize(r));f.close() end
end
function X.clear()
 if fs.exists(path) then fs.delete(path) end
end
function X.read()
 if not fs.exists(path) then return nil end
 local f=fs.open(path,'r');if not f then return nil end
 local raw=f.readAll();f.close()
 local ok,r=pcall(textutils.unserialize,raw)
 return ok and type(r)=='table' and r or nil
end
local function field(m,x,y,width,label,value,accent)
 put(m,x,y,label,C.gray)
 put(m,x,y+1,text(value):sub(1,width),accent or C.white)
end
function X.draw(m,r)
 -- Larger font on large monitors, compact layout on small ones.
 pcall(function() m.setTextScale(1) end)
 local w,h=m.getSize()
 if w<45 or h<20 then pcall(function() m.setTextScale(0.5) end);w,h=m.getSize() end
 m.setBackgroundColor(C.black);m.clear()
 local t=os.clock()
 local phase=math.floor(t*3)%4
 local scan=math.floor(t*3)%math.max(1,h-9)
 local name=text(r.name,'UNKNOWN OPERATIVE')
 local rank=text(r.rank or r.title,'UNASSIGNED')
 local status=text(r.status,'UNCONFIRMED')
 local clearance=text(r.clearance,'UNASSIGNED')
 local id=text(r.id,'UNREGISTERED')
 local margin=2
 fill(m,1,1,w,C.red)
 put(m,2,1,'OBLIVIO // PERSONNEL INTELLIGENCE',C.white,C.red)
 put(m,math.max(2,w-17),1,'SECURE / '..clock(),C.white,C.red)
 fill(m,1,2,w,C.gray)
 put(m,2,2,'CLASSIFIED PERSONNEL DATABASE  |  LIVE DOSSIER',C.white,C.gray)
 rule(m,1,3,w,C.red,'=')
 if w<52 or h<23 then
  put(m,2,5,'[ PERSONNEL FILE ]',C.orange)
  put(m,2,7,name:sub(1,w-4),C.white)
  rule(m,2,8,w-3,C.red)
  field(m,2,10,w-4,'DESIGNATION',rank)
  field(m,2,13,w-4,'DEPARTMENT',r.department)
  field(m,2,16,w-4,'CLEARANCE',clearance,C.orange)
  if h>23 then field(m,2,19,w-4,'STATUS',status,C.lime) end
 else
  local left=math.floor(w*0.60)
  local right=left+2
  local rw=w-right-2
  rule(m,left+1,4,h>35 and math.min(w-left-1,20) or w-left-1,C.gray)
  put(m,3,5,'[ IDENTITY CONFIRMED ]',C.orange)
  put(m,3,7,name:sub(1,left-5),C.white)
  rule(m,3,8,left-5,C.red,'=')
  field(m,3,10,left-5,'DESIGNATION / RANK',rank)
  field(m,3,13,left-5,'DEPARTMENT / DIVISION',r.department)
  field(m,3,16,left-5,'SECURITY CLEARANCE',clearance,C.orange)
  field(m,3,19,left-5,'OPERATIONAL STATUS',status,status:upper()=='ACTIVE' and C.lime or C.orange)
  if h>38 then field(m,3,34,left-5,'CYBERNETIC IMPLANTS',r.cybernetics or (name:upper()=='ZERO' and 'NEAR-TOTAL RECONSTRUCTION' or 'AUGMENTED / NOT DOCUMENTED'),C.orange) end
  if h>29 then
   rule(m,3,23,left-5,C.gray)
   put(m,3,25,'PERSONNEL RECORD',C.orange)
   put(m,3,27,'ID  '..id:sub(1,left-8),C.lightGray)
   put(m,3,29,'CREATED  '..text(r.created):sub(1,left-13),C.lightGray)
   put(m,3,31,'UPDATED  '..text(r.updated):sub(1,left-13),C.lightGray)
  end
  -- Right column is a rotating intelligence feed; never fabricates records.
  put(m,right,5,'[ INTELLIGENCE FEED ]',C.orange)
  rule(m,right,6,rw,C.red)
  local entries={
   'PERSONNEL STATUS',status,
   'ACCESS CLEARANCE',clearance,
   'DEPARTMENT',text(r.department),
   'RECORD IDENTIFIER',id,
   'DOSSIER NOTES',text(r.notes,'NO NOTES ON FILE')
  }
  local room=math.max(2,h-13)
  local offset=(math.floor(t/6)*2)%#entries
  for i=1,math.min(math.floor(room/3),#entries/2) do
   local j=((offset+2*(i-1))%#entries)+1
   put(m,right,8+(i-1)*3,entries[j]:sub(1,rw),C.gray)
   put(m,right,9+(i-1)*3,text(entries[j+1]):sub(1,rw),C.white)
  end
  for yy=5,h-5 do put(m,left,yy,'|',yy==5+scan and C.red or C.gray) end
 end
 -- Animated telemetry band, moving scan cursor, and security footer.
 local footer=math.max(5,h-4)
 rule(m,2,footer,w-3,C.red,'=')
 local pulse=(math.floor(t*2)%2==0) and C.orange or C.red
 put(m,2,footer+1,'[ LIVE ]',pulse)
 put(m,12,footer+1,'ENCRYPTED CHANNEL / CENTRAL 40',C.lightGray)
 local barwidth=math.max(0,math.min(20,w-51))
 if barwidth>0 then
  local active=math.floor(t*3)%barwidth+1
  for k=1,barwidth do put(m,w-barwidth-1+k,footer+1,k==active and '|' or '.',k==active and C.orange or C.gray) end
 end
 put(m,2,footer+2,'SECURITY: CLASSIFIED  |  ACCESS LOGGED',C.orange)
 put(m,2,footer+3,'OBLIVIO / EYES ONLY  '..string.rep('.',phase+1),C.white)
 return true
end
return X
]====]
files['lib/tactical_display.lua']=[====[-- OBLIVIO 7.0 / TACTICAL DISPLAY OVERLAYS
local X={}
local C=colors
local file='data/system/hostile_display.dat'
local function put(m,x,y,t,fg,bg)
 local w,h=m.getSize()
 if x>w or y<1 or y>h then return end
 x=math.max(1,x);t=tostring(t or ''):sub(1,w-x+1)
 m.setCursorPos(x,y);m.setTextColor(fg or C.white);m.setBackgroundColor(bg or C.black);m.write(t)
end
local function center(m,y,t,fg,bg)
 local w=m.getSize();t=tostring(t or '')
 put(m,math.max(1,math.floor((w-#t)/2)+1),y,t,fg,bg)
end
local function band(m,y,bg,t)
 local w,h=m.getSize()
 if y<1 or y>h then return end
 put(m,1,y,string.rep(' ',w),C.white,bg)
 if t then center(m,y,t,C.white,bg) end
end
function X.publish(r)
 if not fs.exists('data/system') then fs.makeDir('data/system') end
 local f=fs.open(file,'w');if f then f.write(textutils.serialize(r));f.close() end
end
function X.clear() if fs.exists(file) then fs.delete(file) end end
function X.read()
 if not fs.exists(file) then return nil end
 local f=fs.open(file,'r');if not f then return nil end
 local raw=f.readAll();f.close()
 local ok,r=pcall(textutils.unserialize,raw)
 return ok and type(r)=='table' and r or nil
end
function X.korps(m,r)
 local w,h=m.getSize()
 local tick=math.floor(os.clock()*3)
 m.setBackgroundColor(C.black);m.clear()
 band(m,1,C.red,'OBLIVIO // HOSTILE INTELLIGENCE')
 band(m,2,C.gray,'ENEMY ORGANIZATION / KORPS')
 center(m,4,'[ THREAT IDENTIFIED ]',tick%2==0 and C.red or C.orange)
 local title=tostring(r.name or r.codename or 'KORPS / UNKNOWN')
 center(m,math.max(6,math.floor(h*0.22)),title:sub(1,w),C.white)
 local y=math.max(9,math.floor(h*0.32))
 local fields={
  {'THREAT LEVEL',r.threat or r.threat_level or 'UNRATED'},
  {'HOSTILE STATUS',r.status or 'UNKNOWN'},
  {'KNOWN LEADER',r.leader or r.rank or 'UNCONFIRMED'},
  {'LAST LOCATION',r.location or 'UNCONFIRMED'},
  {'CAPABILITIES',r.capabilities or r.technology or 'CLASSIFIED'},
  {'OBJECTIVE',r.objective or 'NOT DOCUMENTED'}
 }
 for i,f in ipairs(fields) do
  local yy=y+(i-1)*2
  if yy<h-5 then
   put(m,3,yy,f[1]..' /',C.gray)
   put(m,math.min(w,math.max(4,math.floor(w*.42))),yy,tostring(f[2]):sub(1,math.max(1,math.floor(w*.55))),i==1 and C.red or C.white)
  end
 end
 if w>45 then
  local x=w-12
  for k=0,7 do
   local yy=5+k*2
   if yy<h-5 then put(m,x,yy,(tick+k)%3==0 and '!! SIGNAL !!' or '||  KORPS  ||',C.red) end
  end
 end
 band(m,h-3,C.red,'ENEMY FILE / RESTRICTED')
 center(m,h-1,'INTELLIGENCE STREAM '..string.rep('.',tick%4+1),C.orange)
end
function X.nexus(m)
 local w,h=m.getSize()
 if h<8 then return end
 local t=math.floor(os.clock()*2)
 local y=h-2
 band(m,y,C.red,'PRIMARY DIRECTIVE // DESTROY THE NEXUS')
 if w>=52 then center(m,y-1,'OBLIVIO STRATEGIC OBJECTIVE / NEXUS TERMINATION',t%2==0 and C.orange or C.white) end
end
return X
]====]
files['lib/personnel.lua']=[====[-- OBLIVIO 2.2 personnel records: add/view/search/edit/remove without editing Lua
local UI=dofile("lib/ui.lua")
local Data=dofile("lib/data.lua")
local Log=dofile("lib/log.lua")
local P={}
local ProfileDisplay=dofile('lib/personnel_display.lua')
local function showProfile(r,fn)
 ProfileDisplay.publish(r)
 local ok,err=pcall(fn)
 ProfileDisplay.clear()
 if not ok then error(err,0) end
end
-- Visual hierarchy: CC:Tweaked supports fixed-width font only.
local ranks = {
  {id="DIRECTOR", name="DIRETORIA", color=colors.orange, mark="[DIR]"},
  {id="COMMAND", name="ALTO COMANDO", color=colors.purple, mark="[CMD]"},
  {id="CHIEF", name="CHEFIA DE DEPARTAMENTO", color=colors.cyan, mark="[CHF]"},
  {id="RESEARCH", name="PESQUISADOR", color=colors.lightBlue, mark="[R&D]"},
  {id="SECURITY", name="SEGURANCA", color=colors.yellow, mark="[SEC]"},
  {id="OPERATIVE", name="OPERADOR", color=colors.lime, mark="[OPR]"},
  {id="RECRUIT", name="RECRUTA", color=colors.lightGray, mark="[REC]"},
  {id="OTHER", name="OUTRO", color=colors.white, mark="[---]"}
}
local fields={
  {"name","NAME"},{"rank","POSITION / TITLE"},
  {"department","DEPARTMENT"},{"clearance","ACCESS LEVEL"},
  {"status","STATUS"},{"cybernetics","CYBERNETIC IMPLANTS"},{"body_modifications","BODY MODIFICATIONS"},{"notes","NOTES"}
}
local function ask(label,default)
  local presets={
   ['POSITION / TITLE']={'EXECUTIONER','HUNTER','TRACKER','FIELD OPERATIVE','BLACK OPS AGENT','SPECIAL OPERATIONS OFFICER','TACTICAL COMMANDER','SQUAD LEADER','COMBAT SPECIALIST','RECON SPECIALIST','INFILTRATOR','INTELLIGENCE OFFICER','INTERROGATOR','DETENTION OFFICER','CAPTURE SPECIALIST','EXTRACTION SPECIALIST','ASSASSIN','COMMANDER','CO-COMMANDER','DIRECTOR','DEPARTMENT CHIEF','SCIENTIST','LEAD SCIENTIST','RESEARCHER','SENIOR RESEARCHER','MAGIOLOGIST','ARCANE ANALYST','BIOENGINEER','CYBERNETICS ENGINEER','MECHANICAL ENGINEER','ROBOTICS ENGINEER','TECHNICIAN','FIELD MEDIC','MEDICAL OFFICER','FORENSIC ANALYST','DATA ANALYST','SECURITY OFFICER','GUARD','REPLIKA HANDLER','REPLIKA OPERATOR','EXPLORER','NAVIGATOR','LOGISTICS OFFICER','SYSTEM ADMINISTRATOR','ARCHIVIST','RECRUIT'},
   ['DEPARTMENT']={'SPECIAL OPERATIONS','BLACK OPS','HUNTER DIVISION','EXECUTION DIVISION','SEARCH & TERMINATION','SHADOW OPERATIONS','TACTICAL ENFORCEMENT','COMBAT OPERATIONS','TACTICAL RESPONSE','RECONNAISSANCE','INTELLIGENCE','COUNTERINTELLIGENCE','INFILTRATION','SURVEILLANCE','SECURITY','FACILITY SECURITY','CONTAINMENT','DETENTION','INTERROGATION','CAPTURE & RECOVERY','TARGET ACQUISITION','SEARCH & RESCUE','EXTRACTION','COMMAND','HIGH COMMAND','STRATEGIC OPERATIONS','SCIENCE','RESEARCH','EXPERIMENTAL DIVISION','ADVANCED RESEARCH','MAGIOLOGY','ARCANE RESEARCH','ANOMALOUS STUDIES','BIOENGINEERING','GENETICS','CYBERNETICS','ROBOTICS','ARTIFICIAL INTELLIGENCE','ENGINEERING','MECHANICAL ENGINEERING','SYSTEMS ENGINEERING','MAINTENANCE','LOGISTICS','SUPPLY','MEDICAL','FIELD MEDICINE','PSYCHOLOGICAL RESEARCH','FORENSICS','CHEMICAL RESEARCH','PHYSICS','ENERGY RESEARCH','ARCHIVES','DATA ANALYSIS','COMMUNICATIONS','DIPLOMACY','EXPLORATION','FIELD RESEARCH','TECHNOLOGY DEVELOPMENT','WEAPONS RESEARCH','RISK ASSESSMENT','INTERNAL AFFAIRS','PERSONNEL','ADMINISTRATION','TRAINING','REPLIKA DEVELOPMENT','REPLIKA OPERATIONS','KORPS INTELLIGENCE'},
   ['ACCESS LEVEL']={'1','2','3','4','5'},
   ['STATUS']={'ACTIVE','INACTIVE','MISSING','SUSPENDED','DECEASED','UNKNOWN','ON MISSION','ON LEAVE','UNDER INVESTIGATION','CLASSIFIED','DETACHED','REASSIGNED','IN TRAINING','INJURED','CAPTURED','RETIRED','AWAITING ORDERS'}
  }
  local field=({NAME='name',['POSITION / TITLE']='rank',DEPARTMENT='department',['ACCESS LEVEL']='clearance',STATUS='status',NOTES='notes'})[label]
  local options={};local seen={}
  local function add(v)
   if v==nil then return end
   v=tostring(v);if v=='' or seen[v:lower()] then return end
   seen[v:lower()]=true;options[#options+1]=v
  end
  for _,v in ipairs(presets[label] or {}) do add(v) end
  if field then for _,r in ipairs(Data.list('personnel')) do add(r[field]) end end
  local function complete(input)
   local out={}
   for _,v in ipairs(options) do
    if v:lower():sub(1,#input)==input:lower() and #v>#input then out[#out+1]=v:sub(#input+1) end
   end
   return out
  end
  local w=term.getSize()
  term.setTextColor(colors.yellow)
  print(tostring(label):sub(1,w-4))
  term.setTextColor(colors.white);term.setCursorPos(3,9)
  local v,action=UI.fieldInput(default,complete)
  if action then return default or '' end
  if v=='' and default~=nil then return default end
  return v
end

local function rankInfo(r)
  if r and (r.special=="ZERO" or tostring(r.name or ""):upper()=="ZERO") then
    return {id="ZERO",name="AUTORIDADE SUPREMA",color=colors.red,mark="[ZERO]"}
  end
  for _,v in ipairs(ranks) do
    if v.id==tostring(r and r.rank_class or "") then return v end
  end
  -- Existing profiles get a visual category without changing their data.
  local txt=tostring(r and r.rank or ""):upper()
  if txt:find("DIRECTOR",1,true) or txt:find("DIRETOR",1,true) then return ranks[1] end
  if txt:find("COMMAND",1,true) or txt:find("COMANDO",1,true) then return ranks[2] end
  if txt:find("CHIEF",1,true) or txt:find("CHEFE",1,true) then return ranks[3] end
  if txt:find("RESEARCH",1,true) or txt:find("PESQUIS",1,true) then return ranks[4] end
  if txt:find("SECURITY",1,true) or txt:find("SEGUR",1,true) then return ranks[5] end
  if txt:find("OPER",1,true) then return ranks[6] end
  if txt:find("RECR",1,true) then return ranks[7] end
  return ranks[8]
end
local function chooseRank(default)
  local current=default or 'OTHER'
  local options={'KEEP CURRENT CLASS ['..current..']'}
  for _,v in ipairs(ranks) do options[#options+1]=v.mark..' '..v.name end
  local choice=UI.menu('HIERARCHY / CLASSIFICATION',options)
  if not choice or choice==1 then return current end
  return ranks[choice-1].id
end
local function form(old)
  local rec={}
  for i,f in ipairs(fields) do
    UI.header(old and 'EDIT MEMBER' or 'REGISTER MEMBER',string.format('FIELD %02d / %02d',i,#fields))
    term.setCursorPos(3,7)
    rec[f[1]]=ask(f[2],old and old[f[1]] or nil)
  end
  rec.rank_class=chooseRank(old and rankInfo(old).id or "OTHER")
  return rec
end
local function isZero(r)
  return r and (r.special == "ZERO" or tostring(r.name or ""):upper() == "ZERO")
end
local function zeroRecord()
  for _,r in ipairs(Data.list("personnel")) do
    if isZero(r) then return r end
  end
  return nil
end
local function zeroForm(old)
  UI.header("ZERO / SUPREME AUTHORITY")
  print("IDENTITY: ZERO (LOCKED)")
  print("ENTER keeps the current value.")
  local rec={
    name="ZERO", special="ZERO", rank_class="ZERO", rank="SUPREME DIRECTOR",
    department="OBLIVIO HIGH COMMAND", clearance="00 / ABSOLUTE",
    status="ACTIVE", cybernetics="NEAR-TOTAL CYBERNETIC RECONSTRUCTION", body_modifications="SYNTHETIC BODY / DETAILS CLASSIFIED", notes="", title="FOUNDER / LEADER"
  }
  if old then
    for k,v in pairs(old) do rec[k]=v end
  end
  rec.name="ZERO"
  rec.special="ZERO"
  rec.rank_class="ZERO"
  rec.rank=ask("POSITION",rec.rank)
  rec.department=ask("DEPARTMENT",rec.department)
  rec.clearance=ask("ACCESS CLASS",rec.clearance)
  rec.status=ask("STATUS",rec.status)
  rec.title=ask("DESIGNATION",rec.title)
  rec.cybernetics=ask("CYBERNETIC IMPLANTS",rec.cybernetics)
  rec.body_modifications=ask("BODY MODIFICATIONS",rec.body_modifications)
  rec.notes=ask("NOTES",rec.notes)
  return rec
end
local function zeroDetails(r)
  showProfile(r,function() UI.block({
    {text='[ ZERO ]',color=colors.red},
    {text='SUPREME AUTHORITY',color=colors.red},
    {text='FOUNDER / LEADER',color=colors.red},
    {text='IDENTITY: ZERO'},
    {text='DESIGNATION: '..tostring(r.title or 'FOUNDER / LEADER')},
    {text='POSITION: '..tostring(r.rank or 'SUPREME DIRECTOR')},
    {text='DEPARTMENT: '..tostring(r.department or 'HIGH COMMAND')},
    {text='ACCESS: '..tostring(r.clearance or '00 / ABSOLUTE'),color=colors.red},
    {text='STATUS: '..tostring(r.status or 'ACTIVE')},
    {text='CYBERNETICS: '..tostring(r.cybernetics or 'NEAR-TOTAL RECONSTRUCTION'),color=colors.orange},
    {text='BODY MODS: '..tostring(r.body_modifications or 'SYNTHETIC BODY / CLASSIFIED')},
    {text='NOTES: '..tostring(r.notes or '')},
    {text='RECORD ID: '..tostring(r.id)},
    {text='UPDATED: '..tostring(r.updated or '?')}
  },'ZERO / SUPREME AUTHORITY') end)
end
local function zeroMenu()
  while true do
    local r=zeroRecord()
    if not r then
      UI.header('ZERO / SUPREME AUTHORITY')
      print('ZERO profile not found in saved records.')
      print('Existing data was not changed.')
      print('Restore your data/personnel backup if needed.')
      UI.pause()
      return
    end
    local choice=UI.menu('ZERO / SUPREME AUTHORITY',{
      'VIEW LEADER PROFILE','UPDATE LEADER PROFILE','RETURN'
    })
    if not choice or choice==3 then return end
    if choice==1 then zeroDetails(r)
    elseif choice==2 then
      local changed=zeroForm(r)
      local ok=Data.update('personnel',r.id,changed)
      if ok then Log.write('PERSONNEL','Updated ZERO leader profile') end
      print(ok and 'ZERO profile updated.' or 'Save failed.')
      UI.pause()
    end
  end
end
local function details(r)
  if isZero(r) then zeroDetails(r);return end
  local v=rankInfo(r)
  local lines={
    {text=v.mark..' '..v.name,color=v.color},
    {text=tostring(r.name or 'UNNAMED'),color=v.color},
    {text='RECORD ID: '..tostring(r.id),color=colors.gray}
  }
  for _,f in ipairs(fields) do
    lines[#lines+1]={text=f[2]..': '..tostring(r[f[1]] or '')}
  end
  lines[#lines+1]={text='CREATED: '..tostring(r.created or '?'),color=colors.gray}
  lines[#lines+1]={text='UPDATED: '..tostring(r.updated or '?'),color=colors.gray}
  showProfile(r,function() UI.block(lines,'PERSONNEL / MEMBER PROFILE') end)
end
local function selectRecord()
  UI.header("PERSONNEL / SEARCH")
  write("Name / department (blank = all): ")
  local q=read():lower()
  local matches={}
  for _,r in ipairs(Data.list("personnel")) do
    local s=(tostring(r.name or "").." "..tostring(r.department or "").." "..tostring(r.id or "")):lower()
    if q=="" or s:find(q,1,true) then matches[#matches+1]=r end
  end
  if #matches==0 then print("No matching records.");UI.pause();return nil end
  local options={}
  for _,r in ipairs(matches) do
    local v=rankInfo(r)
    options[#options+1]=v.mark..' '..tostring(r.name or 'UNNAMED')..' / '..tostring(r.department or '-')
  end
  local selected=UI.menu('PERSONNEL / SELECT RECORD',options)
  return selected and matches[selected] or nil
end
local function editOrView(r)
  while true do
    local action=UI.menu('PERSONNEL / RECORD ACTIONS',{'VIEW PROFILE','EDIT PROFILE','DELETE PROFILE','RETURN'})
    if not action or action==4 then return end
    if action==1 then details(r)
    elseif action==2 then
      if isZero(r) then zeroMenu(); return end
      local changed=form(r)
      if changed.name=="" then print("Name cannot be empty.");UI.pause()
      elseif Data.update("personnel",r.id,changed) then
        Log.write("PERSONNEL","Updated member "..r.id)
        r=Data.read("personnel",r.id)
        print("Record updated.");UI.pause()
      else print("Save failed.");UI.pause() end
    elseif action==3 then
      if isZero(r) then
        print("ZERO profile is protected from deletion.")
        UI.pause(); return
      end
      UI.header("CONFIRM RECORD DELETION")
      print("Delete "..tostring(r.name).."? This cannot be undone.")
      write("Type DELETE to confirm: ")
      if read()=="DELETE" then
        if Data.delete("personnel",r.id) then
          Log.write("PERSONNEL","Deleted member "..r.id)
          print("Record deleted.")
        else print("Delete failed.") end
        UI.pause();return
      end
    end
  end
end
function P.menu()
  while true do
    local choice=UI.menu("PERSONNEL / MEMBER ARCHIVES",{
      "ZERO / SUPREME AUTHORITY","REGISTER NEW MEMBER","SEARCH / VIEW / EDIT MEMBER","LIST ALL MEMBERS","RETURN"
    })
    if not choice or choice==5 then return end
    if choice==1 then zeroMenu()
    elseif choice==2 then
      local rec=form(nil)
      if rec.name=="" then print("Name cannot be empty.");UI.pause()
      elseif rec.name:upper()=="ZERO" then print("Use ZERO / SUPREME AUTHORITY for this name.");UI.pause()
      else
        local ok,id=Data.create("personnel",rec)
        if ok then Log.write("PERSONNEL","Created member "..id) end
        print(ok and ("Member saved. ID: "..id) or "Save failed.")
        UI.pause()
      end
    elseif choice==3 then
      local r=selectRecord()
      if r then editOrView(r) end
    elseif choice==4 then
      local all=Data.list("personnel")
      local lines={{text='TOTAL MEMBERS: '..#all,color=colors.red}}
      for i,r in ipairs(all) do
        local v=rankInfo(r)
        lines[#lines+1]={text=v.mark..' '..tostring(r.name or 'UNNAMED')..' | '..tostring(r.status or ''),color=v.color}
      end
      lines[#lines+1]={text='USE SEARCH TO OPEN OR EDIT PROFILES',color=colors.gray}
      UI.block(lines,'PERSONNEL / SUMMARY')
    end
  end
end
return P
]====]
files['lib/pocket_server.lua']=[====[-- OBLIVIO 5.1 / authenticated Pocket data service (lockout, DEFCON, search, audit)
local M={}
local Secure=dofile('lib/secure.lua')
local Data=dofile('lib/data.lua')
local Log=dofile('lib/log.lua')
local Control=dofile('lib/control.lua')
local Alert=dofile('lib/alert.lua')
local categories={projects=true,experiments=true,missions=true,personnel=true,replikas=true,threats=true,incidents=true,korps=true,korps_scientists=true}
local pending,sessions={},{}
local function send(id,msg) msg.action=msg.action or 'MOBILE_RESULT';rednet.send(id,msg,'oblivio_v2') end
local function clean(v,depth)
  if depth>5 then return nil end
  if type(v)=='string' then return v:sub(1,4000) end
  if type(v)=='number' or type(v)=='boolean' then return v end
  if type(v)~='table' then return nil end
  local t={};local n=0
  for k,x in pairs(v) do
    if (type(k)=='string' and #k<=64 or type(k)=='number') and n<120 then
      local z=clean(x,depth+1)
      if z~=nil then t[k]=z;n=n+1 end
    end
  end
  return t
end
local function authorized(id,m)
  local sess=sessions[id]
  return sess and sess.token==m.token and os.clock()<sess.expires
end
local function protected(kind,r)
  if kind~='personnel' then return false end
  return tostring(r.name or ''):upper()=='ZERO' or tostring(r.codename or ''):upper()=='ZERO'
end
local function archiveList()
  local out={}
  for _,kind in ipairs({'archives','logs'}) do
    local path='data/'..kind
    if fs.exists(path) and fs.isDir(path) then
      for _,name in ipairs(fs.list(path)) do
        if not fs.isDir(path..'/'..name) then out[#out+1]={kind=kind,name=name} end
      end
    end
  end
  return out
end
local function matches(r,q)
  if not q or q=='' then return true end
  q=tostring(q):lower():sub(1,60)
  local hay={}
  for _,k in ipairs({'name','codename','status','faction','location','type','alignment','id','model','commander'}) do
    if r[k]~=nil then hay[#hay+1]=tostring(r[k]) end
  end
  return table.concat(hay,' '):lower():find(q,1,true)~=nil
end
local function statusRows(cfg)
  local okS,s=pcall(Control.readSensors,cfg.sensors or {})
  local okO,o=pcall(Control.outputStatus,cfg.outputs or {})
  local alarms,sc,on,oc=0,0,0,0
  if okS and type(s)=='table' then for _,v in pairs(s) do sc=sc+1;if v then alarms=alarms+1 end end end
  if okO and type(o)=='table' then for _,v in pairs(o) do oc=oc+1;if v then on=on+1 end end end
  local function n(kind) local ok,c=pcall(Data.count,kind);return ok and c or 0 end
  return {
    Alert.label(),
    'CORE: ONLINE  NODE '..os.getComputerID(),
    'SENSORS: '..sc..'  TRIGGERED: '..alarms,
    'OUTPUTS ON: '..on..'/'..oc,
    'REPLIKAS: '..n('replikas'),
    'THREATS: '..n('threats'),
    'INCIDENTS: '..n('incidents'),
    'KORPS: '..n('korps')..'  SCIENTISTS: '..n('korps_scientists'),
    'PERSONNEL: '..n('personnel'),
    'PROJECTS: '..n('projects')..'  EXPERIMENTS: '..n('experiments'),
    'MISSIONS: '..n('missions')
  }
end
function M.handle(id,m,cfg)
  if m.action=='MOBILE_CHALLENGE' then
    local info=Secure.challengeInfo()
    if not info then send(id,{action='MOBILE_CHALLENGE_RESULT',ok=false,error='Vault not configured'});return true end
    local locked,wait=Alert.locked('mobile:'..id)
    if locked then send(id,{action='MOBILE_CHALLENGE_RESULT',ok=false,error='Locked for '..wait..'s'});return true end
    local nonce=Secure.sha256(tostring(os.epoch('utc'))..':'..tostring(math.random())..':'..tostring(id)..':'..tostring(os.clock()))
    pending[id]={nonce=nonce,expires=os.clock()+45}
    send(id,{action='MOBILE_CHALLENGE_RESULT',ok=true,nonce=nonce,salt=info.salt,rounds=info.rounds})
    return true
  elseif m.action=='MOBILE_LOGIN' then
    local key='mobile:'..id
    local locked,wait=Alert.locked(key)
    local p=pending[id];pending[id]=nil
    if locked then
      send(id,{action='MOBILE_LOGIN_RESULT',ok=false,error='Locked for '..wait..'s'})
      return true
    end
    local ok=p and os.clock()<p.expires and Secure.verifyChallenge(m.proof,p.nonce)
    if ok then
      Alert.clear(key)
      local token=Secure.sha256(tostring(os.epoch('utc'))..':'..tostring(math.random())..':'..tostring(id)..':'..tostring(os.clock()))
      sessions[id]={token=token,expires=os.clock()+1800}
      Log.write('MOBILE_AUTH','Pocket '..id..' authenticated')
      send(id,{action='MOBILE_LOGIN_RESULT',ok=true,token=token})
    else
      local n=Alert.fail(key)
      Log.write('MOBILE_AUTH','Pocket '..id..' rejected (failure '..n..')')
      if n>=3 then
        local changed=Alert.change(6,'POCKET SECURITY / 3 FAILED PASSWORDS / NODE '..id)
        if not fs.exists('data/system') then fs.makeDir('data/system') end
        local flag=fs.open('data/system/wicked_login_reboot.flag','w')
        if flag then flag.write('POCKET LOCK / REBOOT REQUIRED');flag.close() end
        if fs.exists('data/system/display_authenticated.flag') then
          fs.delete('data/system/display_authenticated.flag')
        end
        sessions={}
        pending={}
        if not changed then Log.write('MOBILE_AUTH','WARNING: DEFCON 6 activation failed') end
        send(id,{action='MOBILE_LOGIN_RESULT',ok=false,error='WICKED RISES / CENTRAL LOCKED'})
        os.queueEvent('oblivio_wicked_lock')
      else
        send(id,{action='MOBILE_LOGIN_RESULT',ok=false,error='Access denied'})
      end
    end
    return true
  elseif m.action=='MOBILE_DATA' then
    if not authorized(id,m) then send(id,{ok=false,error='Session expired; log in again'});return true end
    sessions[id].expires=os.clock()+1800
    local kind=m.kind
    local level=Alert.get()
    if m.op~='categories' and kind~='defcon' and kind~='status' then
      if level==6 or level==5 or level==4 then
        send(id,{ok=false,error='DEFCON '..level..' / REMOTE MODULE LOCKED'});return true
      end
      if level==3 then
        if kind~='projects' and kind~='experiments' and kind~='logs' then
          send(id,{ok=false,error='DEFCON 3 / REMOTE MODULE LOCKED'});return true
        end
        if m.op~='list' and m.op~='read' then
          send(id,{ok=false,error='DEFCON 3 / READ ONLY'});return true
        end
      end
      if level==2 and kind=='infrastructure' and m.op=='toggle' then
        send(id,{ok=false,error='DEFCON 2 / CENTRAL ADMIN ONLY'});return true
      end
    end
    if m.op=='categories' then
      send(id,{ok=true,data={'status','replikas','threats','incidents','korps','korps_scientists','personnel','projects','experiments','missions','archives','logs','infrastructure','defcon'}})
    elseif kind=='status' then
      local out={}
      for i,row in ipairs(statusRows(cfg)) do out[#out+1]={id=tostring(i),name=row} end
      send(id,{ok=true,data=out})
    elseif kind=='defcon' then
      if m.op=='list' then
        local current=Alert.get()
        local out={}
        for _,lv in ipairs({1,2,3,4,5,6}) do
          out[#out+1]={id=tostring(lv),name='DEFCON '..lv..' '..Alert.levels()[lv].name,status=lv==current and 'ACTIVE' or nil}
        end
        send(id,{ok=true,data=out})
      elseif m.op=='toggle' then
        local lv=tonumber(m.id)
        if not lv or not Alert.levels()[lv] then send(id,{ok=false,error='Invalid level'});return true end
        local current=Alert.get()
        if (current==5 or current==6) and lv~=1 then
          send(id,{ok=false,error='RESET TO DEFCON 1 REQUIRED'});return true
        end
        if lv==5 or lv==6 then
          send(id,{ok=false,error='ENGAGE SPECIAL PROTOCOL AT CENTRAL ONLY'});return true
        end
        local ok=Alert.change(lv,'POCKET '..id)
        send(id,{ok=ok,error=ok and nil or 'Save failed'})
      else send(id,{ok=false,error='Unknown operation'}) end
    elseif categories[kind] then
      if m.op=='list' then
        local items=Data.list(kind);local out={}
        for _,r in ipairs(items) do if #out<300 and matches(r,m.query) then out[#out+1]={id=r.id,name=r.name or r.codename or r.title or 'UNNAMED',status=r.status,threat=r.threat or r.threat_level} end end
        send(id,{ok=true,data=out})
      elseif m.op=='read' then
        local r=Data.read(kind,m.id or '')
        send(id,{ok=r~=nil,data=r,error=r and nil or 'Record not found'})
      elseif m.op=='create' then
        if type(m.record)~='table' then send(id,{ok=false,error='Invalid record'});return true end
        local ok,rid=Log.withActor('POCKET '..id,Data.create,kind,clean(m.record,0))
        Log.write('MOBILE_WRITE','Pocket '..id..' created '..kind)
        send(id,{ok=ok,id=rid})
      elseif m.op=='update' then
        local old=Data.read(kind,m.id or '')
        if not old or type(m.record)~='table' then send(id,{ok=false,error='Record missing'});return true end
        local record=clean(m.record,0)
        if protected(kind,old) and not protected(kind,record) then send(id,{ok=false,error='ZERO identity protected'});return true end
        local ok=Log.withActor('POCKET '..id,Data.update,kind,m.id,record)
        Log.write('MOBILE_WRITE','Pocket '..id..' updated '..kind)
        send(id,{ok=ok})
      elseif m.op=='delete' then
        local old=Data.read(kind,m.id or '')
        if not old then send(id,{ok=false,error='Not found'});return true end
        if protected(kind,old) then send(id,{ok=false,error='ZERO cannot be deleted'});return true end
        local ok=Log.withActor('POCKET '..id,Data.delete,kind,m.id)
        Log.write('MOBILE_WRITE','Pocket '..id..' deleted '..kind..' (moved to archives)')
        send(id,{ok=ok})
      else send(id,{ok=false,error='Unknown operation'}) end
    elseif kind=='archives' or kind=='logs' then
      if m.op=='list' then
        local out={}
        for _,v in ipairs(archiveList()) do if v.kind==kind then out[#out+1]={id=v.name,name=v.name} end end
        send(id,{ok=true,data=out})
      elseif m.op=='read' then
        local name=tostring(m.id or '')
        if not name:match('^[%w%._%-]+$') or name:find('..',1,true) then send(id,{ok=false,error='Invalid name'});return true end
        local path='data/'..kind..'/'..name
        local f=fs.open(path,'r')
        if not f then send(id,{ok=false,error='File not found'});return true end
        local body=f.read(12000) or '';f.close()
        send(id,{ok=true,data={name=name,content=body}})
      else send(id,{ok=false,error='Archive is read only'}) end
    elseif kind=='infrastructure' then
      local outs=cfg.outputs or {}
      if m.op=='list' then
        local states=Control.outputStatus(outs)
        local out={}
        for name,state in pairs(states) do out[#out+1]={id=name,name=name,status=state and 'ON' or 'OFF'} end
        table.sort(out,function(a,b)return a.name<b.name end)
        send(id,{ok=true,data=out})
      elseif m.op=='toggle' then
        if not outs[m.id or ''] then send(id,{ok=false,error='Unknown output'});return true end
        local ok,detail=Control.toggle(outs,m.id)
        Log.write('MOBILE_CONTROL','Pocket '..id..' '..tostring(m.id)..' '..tostring(detail))
        send(id,{ok=ok,error=ok and nil or detail})
      else send(id,{ok=false,error='Unknown operation'}) end
    else send(id,{ok=false,error='Invalid category'}) end
    return true
  end
  return false
end
return M
]====]
files['lib/report.lua']=[====[-- OBLIVIO 5.1 / daily briefing builder, archive and printer output
local Data=dofile('lib/data.lua')
local Control=dofile('lib/control.lua')
local Alert=dofile('lib/alert.lua')
local Log=dofile('lib/log.lua')
local R={}
local publicCats={SENSOR=true,DEFCON=true,LOCKDOWN=true,SYSTEM=true,CONTROL=true,REMOTE_CONTROL=true,MOBILE_CONTROL=true}
local function safe(fn,default)
  local ok,v=pcall(fn)
  if ok and v~=nil then return v end
  return default
end
function R.build(cfg)
  local lines={}
  local function add(text,color) lines[#lines+1]={text=tostring(text),color=color} end
  local level,info=Alert.info()
  add('OBLIVIO DAILY BRIEFING',colors.red)
  add(os.date('%Y-%m-%d %H:%M'),colors.gray)
  add('')
  add(Alert.label(),info.color)
  local sensors=safe(function() return Control.readSensors(cfg.sensors or {}) end,{})
  local outputs=safe(function() return Control.outputStatus(cfg.outputs or {}) end,{})
  local triggered,total,on,totalO={},0,0,0
  for name,state in pairs(sensors) do total=total+1;if state then triggered[#triggered+1]=name end end
  for _,state in pairs(outputs) do totalO=totalO+1;if state then on=on+1 end end
  table.sort(triggered)
  add('SENSORS: '..total..'  TRIGGERED: '..#triggered,#triggered>0 and colors.red or colors.lime)
  for _,name in ipairs(triggered) do add('  ! '..name,colors.red) end
  add('OUTPUTS ON: '..on..'/'..totalO)
  add('')
  local highest,hostile,open=0,0,0
  for _,kind in ipairs({'replikas','threats','incidents','korps','korps_scientists'}) do
    for _,r in ipairs(safe(function() return Data.list(kind) end,{})) do
      local n=tonumber(r.threat or r.threat_level)
      if n then highest=math.max(highest,math.max(0,math.min(5,math.floor(n)))) end
      if kind=='replikas' and tostring(r.alignment or ''):upper()=='HOSTILE' then hostile=hostile+1 end
      if kind=='incidents' then
        local s=tostring(r.status or ''):upper()
        if s~='CLOSED' and s~='RESOLVED' and s~='CONTAINED' then open=open+1 end
      end
    end
  end
  add('INTELLIGENCE',colors.orange)
  add('  REPLIKAS: '..Data.count('replikas')..'  HOSTILE: '..hostile)
  add('  THREATS: '..Data.count('threats'))
  add('  INCIDENTS: '..Data.count('incidents')..'  OPEN: '..open,open>0 and colors.yellow or nil)
  add('  KORPS: '..Data.count('korps')..'  SCIENTISTS: '..Data.count('korps_scientists'))
  add('  HIGHEST THREAT: '..highest..'/5',highest>=4 and colors.red or colors.lime)
  add('')
  add('OPERATIONS',colors.cyan)
  add('  PROJECTS: '..Data.count('projects')..'  EXPERIMENTS: '..Data.count('experiments'))
  add('  PERSONNEL: '..Data.count('personnel'))
  local active={}
  for _,m in ipairs(safe(function() return Data.list('missions') end,{})) do
    if tostring(m.status or ''):upper()=='ACTIVE' then active[#active+1]=tostring(m.name or 'UNNAMED') end
  end
  add('  MISSIONS: '..Data.count('missions')..'  ACTIVE: '..#active)
  for _,name in ipairs(active) do add('   > '..name,colors.lime) end
  add('')
  add('RECENT ALERTS',colors.yellow)
  local shown=0
  local entries=Log.readLast(150)
  for i=#entries,1,-1 do
    local time,cat,msg=entries[i]:match('^%S+ (%S+) | (%S+) | (.*)$')
    if cat and publicCats[cat] and cat~='SYSTEM' and cat~='CONTROL' then
      add('  '..time:sub(1,5)..' '..cat..' '..msg,colors.lightGray)
      shown=shown+1
      if shown>=6 then break end
    end
  end
  if shown==0 then add('  NO RECENT ALERTS',colors.gray) end
  return lines
end
function R.plain(lines)
  local out={}
  for _,l in ipairs(lines) do out[#out+1]=l.text end
  return out
end
function R.save(strings)
  if not fs.exists('data/archives') then fs.makeDir('data/archives') end
  local path='data/archives/briefing_'..os.date('%Y%m%d_%H%M%S')..'.txt'
  local f=fs.open(path,'w')
  if not f then return nil end
  for _,s in ipairs(strings) do f.writeLine(s) end
  f.close()
  return path
end
function R.print(strings,title)
  local p=peripheral.find and peripheral.find('printer') or nil
  if not p then return false,'No printer attached' end
  local wrapped={}
  for _,s in ipairs(strings) do
    s=tostring(s)
    if s=='' then wrapped[#wrapped+1]='' end
    while #s>0 do wrapped[#wrapped+1]=s:sub(1,25);s=s:sub(26) end
  end
  local page,i=0,1
  while i<=#wrapped do
    if not p.newPage() then return false,'Printer needs paper and ink' end
    page=page+1
    p.setPageTitle((title or 'OBLIVIO')..' '..page)
    local w,h=p.getPageSize()
    for y=1,h do
      if i>#wrapped then break end
      p.setCursorPos(1,y)
      p.write(wrapped[i]:sub(1,w))
      i=i+1
    end
    if not p.endPage() then return false,'Could not finish the page' end
  end
  return true,page..' page(s) printed'
end
return R
]====]
files['lib/secure.lua']=[====[-- OBLIVIO 3.0: SHA-256 salted, iterated password verifier.
-- Passwords are not stored; records themselves are NOT encrypted at rest.
local S={}
local b=bit32
local band,bor,bxor,bnot,rshift,lshift,rrotate=b.band,b.bor,b.bxor,b.bnot,b.rshift,b.lshift,b.rrotate
local K={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
local function add(...) local n=0 for i=1,select('#',...) do n=(n+select(i,...))%4294967296 end return n end
function S.sha256(msg)
  msg=tostring(msg or '')
  local bytes={msg:byte(1,#msg)};local bitlen=#bytes*8
  bytes[#bytes+1]=128
  while (#bytes%64)~=56 do bytes[#bytes+1]=0 end
  local high=math.floor(bitlen/4294967296);local low=bitlen%4294967296
  for _,v in ipairs({high,low}) do for j=3,0,-1 do bytes[#bytes+1]=band(rshift(v,j*8),255) end end
  local H={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
  for pos=1,#bytes,64 do
    local w={}
    for i=0,15 do local j=pos+i*4;w[i]=add(lshift(bytes[j],24),lshift(bytes[j+1],16),lshift(bytes[j+2],8),bytes[j+3]) end
    for i=16,63 do
      local x=w[i-15];local y=w[i-2]
      local s0=bxor(rrotate(x,7),rrotate(x,18),rshift(x,3))
      local s1=bxor(rrotate(y,17),rrotate(y,19),rshift(y,10))
      w[i]=add(w[i-16],s0,w[i-7],s1)
    end
    local a,c,d,e,f,g,h,j=H[1],H[2],H[3],H[4],H[5],H[6],H[7],H[8]
    for i=0,63 do
      local s1=bxor(rrotate(f,6),rrotate(f,11),rrotate(f,25))
      local ch=bxor(band(f,g),band(bnot(f),h))
      local t1=add(j,s1,ch,K[i+1],w[i])
      local s0=bxor(rrotate(a,2),rrotate(a,13),rrotate(a,22))
      local maj=bxor(band(a,c),band(a,d),band(c,d))
      local t2=add(s0,maj)
      a,c,d,e,f,g,h,j=add(t1,t2),a,c,d,add(e,t1),f,g,h
    end
    for i,v in ipairs({a,c,d,e,f,g,h,j}) do H[i]=add(H[i],v) end
  end
  local res={} for i=1,8 do res[i]=string.format('%08x',H[i]) end
  return table.concat(res)
end
local path='data/security/vault.dat'
local function readConfig()
  if not fs.exists(path) then return nil end
  local f=fs.open(path,'r');if not f then return nil end
  local raw=f.readAll();f.close()
  local ok,t=pcall(textutils.unserialize,raw)
  if ok and type(t)=='table' and t.salt and t.hash and t.rounds then return t end
  return nil
end
local function digest(password,salt,rounds)
  local value=S.sha256(salt..':'..password)
  for i=2,rounds do value=S.sha256(value..':'..salt) end
  return value
end
local function equal(a,c)
  if type(a)~='string' or type(c)~='string' then return false end
  local x=bxor(#a,#c)
  for i=1,math.max(#a,#c) do x=bor(x,bxor(a:byte(i) or 0,c:byte(i) or 0)) end
  return x==0
end
function S.configured() return readConfig()~=nil end
function S.challengeInfo()
  local v=readConfig()
  if not v then return nil end
  return {salt=v.salt,rounds=v.rounds}
end
function S.verifyChallenge(proof,nonce)
  local v=readConfig()
  if not v or type(proof)~='string' or type(nonce)~='string' then return false end
  return equal(proof,S.sha256(v.hash..':'..nonce))
end
function S.proof(password,salt,rounds,nonce)
  rounds=tonumber(rounds)
  if type(salt)~='string' or type(nonce)~='string' or not rounds or rounds<1 or rounds>100000 then return nil end
  return S.sha256(digest(password,salt,rounds)..':'..nonce)
end
function S.setup(password)
  if S.configured() then return false,'Already configured' end
  if type(password)~='string' or #password<8 then return false,'Use at least 8 characters' end
  fs.makeDir('data/security')
  local salt=S.sha256(tostring(os.epoch('utc'))..':'..tostring(os.getComputerID())..':'..tostring(math.random())..':'..tostring(os.clock()))
  local rounds=1200
  local f=fs.open(path,'w');if not f then return false,'Cannot write vault' end
  f.write(textutils.serialize({version=1,algo='SHA256-ITERATED',salt=salt,rounds=rounds,hash=digest(password,salt,rounds)}));f.close()
  return true
end
function S.verify(password)
  local v=readConfig();if not v then return false end
  return equal(v.hash,digest(password,v.salt,v.rounds))
end
function S.change(old,new)
  if not S.verify(old) then return false,'Invalid old password' end
  if #new<8 then return false,'Use at least 8 characters' end
  local v=readConfig();v.hash=digest(new,v.salt,v.rounds)
  local f=fs.open(path,'w');if not f then return false,'Cannot write vault' end
  f.write(textutils.serialize(v));f.close();return true
end
return S
]====]
files['lib/theme.lua']=[====[-- OBLIVIO 5.1 / color themes (set cfg.theme = 'military' | 'amber' | 'phosphor' | 'ice')
local T={}
local themes={
  military={accent=colors.red,sub=colors.orange},
  amber={accent=colors.orange,sub=colors.yellow},
  phosphor={accent=colors.lime,sub=colors.green},
  ice={accent=colors.cyan,sub=colors.lightBlue}
}
local current
local alertMod
local function theme()
  if current then return current end
  local name='military'
  local ok,cfg=pcall(dofile,'config.lua')
  if ok and type(cfg)=='table' and themes[cfg.theme or ''] then name=cfg.theme end
  current=themes[name]
  return current
end
local function alert()
  if alertMod==nil then
    local ok,m=pcall(dofile,'lib/alert.lua')
    alertMod=(ok and type(m)=='table') and m or false
  end
  return alertMod or nil
end
function T.get() return theme() end
-- DEFCON level and its color, or nil when the alert module is missing (Pocket).
function T.defcon()
  local A=alert()
  if not A then return nil end
  local lv=A.get()
  return lv,A.levels()[lv].color
end
-- OBLIVIO military identity is permanently red, independent of DEFCON.
function T.accent() return colors.red end
function T.sub() return colors.orange end
return T
]====]
files['lib/ui.lua']=[====[-- OBLIVIO 5.1 / UI toolkit (themed, DEFCON-aware)
local UI = {}
local okT,Theme=pcall(dofile,'lib/theme.lua')
if not okT or type(Theme)~='table' then Theme=nil end
local function accent() return Theme and Theme.accent() or colors.red end
UI.accent=accent
function UI.size() return term.getSize() end
function UI.clear()
  term.setBackgroundColor(colors.black);term.setTextColor(colors.white)
  term.clear();term.setCursorPos(1,1)
end
function UI.center(y,text,color)
  local w=term.getSize();text=tostring(text or '')
  term.setTextColor(color or colors.white)
  term.setCursorPos(math.max(1,math.floor((w-math.min(#text,w))/2)+1),y)
  term.write(text:sub(1,w))
end
function UI.line(y)
  local w=term.getSize();term.setTextColor(accent())
  term.setCursorPos(1,y);term.write(string.rep('-',w))
end
-- Colored progress bar made of background-filled cells (works on term or a monitor).
function UI.bar(x,y,width,value,max,color,target)
  target=target or term
  value=tonumber(value) or 0
  max=math.max(1,tonumber(max) or 1)
  local filled=math.floor(math.min(1,math.max(0,value/max))*width+0.5)
  if value>0 and filled==0 then filled=1 end
  target.setCursorPos(x,y)
  if filled>0 then target.setBackgroundColor(color or colors.lime);target.write((' '):rep(filled)) end
  if width-filled>0 then target.setBackgroundColor(colors.gray);target.write((' '):rep(width-filled)) end
  target.setBackgroundColor(colors.black)
end
function UI.header(title,subtitle)
  UI.clear()
  local w=term.getSize()
  term.setBackgroundColor(colors.red)
  term.setTextColor(colors.white)
  term.setCursorPos(1,1);term.write(string.rep(' ',w))
  UI.center(1,'O B L I V I O  //  CENTRAL COMMAND',colors.white)
  term.setBackgroundColor(colors.black)
  if Theme then
    local lv,col=Theme.defcon()
    if lv then
      local tag=' D'..lv..' '
      term.setCursorPos(math.max(1,w-#tag+1),1)
      term.setBackgroundColor(colors.red);term.setTextColor(colors.white);term.write(tag)
      term.setBackgroundColor(colors.black)
    end
  end
  UI.line(2)
  UI.center(3,'[ '..tostring(title or 'COMMAND INTERFACE')..' ]',colors.white)
  if subtitle then UI.center(4,tostring(subtitle),colors.gray) end
end
function UI.footer(text)
  local _,h=term.getSize();UI.line(h-1)
  UI.center(h,text or 'W/S SELECT | ENTER/SPACE OPEN | NUMBER + ENTER',colors.gray)
end
function UI.message(text,color)
  term.setTextColor(color or colors.white);print(tostring(text))
end
function UI.confirm(text,title)
  UI.header(title or 'CONFIRMATION')
  UI.center(7,text,colors.yellow)
  UI.center(9,'[Y] YES        [N] NO',colors.lightGray)
  UI.footer('Y CONFIRM | N / Q / ESC CANCEL')
  while true do
    local e,k=os.pullEvent()
    if e=='char' then
      k=k:lower()
      if k=='y' then return true elseif k=='n' or k=='q' then return false end
    elseif e=='key' and k==keys.escape then return false end
  end
end
-- Navigation: W/S, up/down, ENTER/SPACE; number + ENTER; Q/ESC to return.
function UI.menu(title,items)
  if #items==0 then return nil end
  local selected=1;local digits='';local offset=1
  while true do
    local w,h=term.getSize()
    local firstY=6;local count=math.max(1,h-firstY-4)
    if selected<offset then offset=selected end
    if selected>=offset+count then offset=selected-count+1 end
    UI.header(title)
    local ac=accent()
    for j=1,count do
      local i=offset+j-1
      if i>#items then break end
      local y=firstY+j-1
      local active=i==selected
      term.setBackgroundColor(active and ac or colors.black)
      term.setTextColor(active and colors.black or colors.lightGray)
      local label=string.format('%02d  %s',i,tostring(items[i]))
      local marker=active and '> ' or '  '
      local display=(marker..label):sub(1,math.max(1,w-2))
      term.setCursorPos(3,y)
      term.write(display)
      term.setBackgroundColor(colors.black)
    end
    if #items>count then
      term.setTextColor(colors.gray)
      if offset>1 then term.setCursorPos(w,firstY);term.write('^') end
      if offset+count-1<#items then term.setCursorPos(w,firstY+count-1);term.write('v') end
    end
    term.setTextColor(colors.yellow)
    local hint=digits~='' and ('NUMBER: '..digits..'  [ENTER]') or ('SELECTED '..selected..' / '..#items)
    UI.center(h-3,hint,colors.yellow)
    UI.footer('OBLIVIO 7.0 | W/S/A/D | ENTER | Q BACK')
    local event,a=os.pullEvent()
    if event=='oblivio_wicked_lock' then return 0 end
    if event=='key' then
      if a==keys.up then selected=math.max(1,selected-1);digits=''
      elseif a==keys.down then selected=math.min(#items,selected+1);digits=''
      elseif a==keys.enter or a==keys.numPadEnter or a==keys.space then
        if digits~='' then
          local n=tonumber(digits)
          if n and n>=1 and n<=#items then return n end
          digits=''
        else return selected end
      elseif a==keys.backspace then digits=digits:sub(1,-2)
      elseif a==keys.escape then return nil end
    elseif event=='char' then
      local c=a:lower()
      if c=='w' then selected=math.max(1,selected-1);digits=''
      elseif c=='s' then selected=math.min(#items,selected+1);digits=''
      elseif c=='q' then return nil
      elseif c:match('%d') then digits=(digits..c):sub(1,4) end
    elseif event=='paste' then
      local pasted=tostring(a):match('^%s*(%d+)%s*$')
      if pasted then digits=pasted:sub(1,4) end
    elseif event=='term_resize' then offset=1 end
  end
end
-- Centered text with safe word wrapping and optional page breaks.
function UI.block(lines, title)
  local w,h=term.getSize()
  local maxWidth=math.max(8,w-4)
  local expanded={}
  for _,item in ipairs(lines) do
    local value=tostring(item.text or '')
    if value=='' then value=' ' end
    while #value>maxWidth do
      local split=maxWidth
      local prefix=value:sub(1,maxWidth)
      local space=prefix:match('^.*() ')
      if space and space>math.floor(maxWidth/2) then split=space end
      expanded[#expanded+1]={text=value:sub(1,split):gsub('%s+$',''),color=item.color}
      value=value:sub(split+1):gsub('^%s+','')
    end
    expanded[#expanded+1]={text=value,color=item.color}
  end
  local perPage=math.max(1,h-8)
  local page=1
  repeat
    UI.header(title or 'ARCHIVE RECORD')
    local first=(page-1)*perPage+1
    for i=first,math.min(#expanded,first+perPage-1) do
      UI.center(5+i-first,expanded[i].text,expanded[i].color or colors.white)
    end
    local pages=math.max(1,math.ceil(#expanded/perPage))
    UI.footer('ENTER/SPACE NEXT | Q/ESC BACK | '..page..'/'..pages)
    while true do
      local event,key=os.pullEvent()
      if event=='key' then
        if key==keys.enter or key==keys.numPadEnter or key==keys.space then
          page=page+1;break
        elseif key==keys.escape then return end
      elseif event=='char' and key:lower()=='q' then return end
    end
  until page>math.max(1,math.ceil(#expanded/perPage))
end

-- OBLIVIO 5.3: unified dossier editor, real suggestion list on TAB.
-- completion(input) returns suffixes, as in CC:Tweaked read().
function UI.fieldInput(default,completion,opts)
 opts=opts or {}
 local w,h=term.getSize()
 local startX,startY=term.getCursorPos()
 -- Ensure input is never written over another field or the fixed footer.
 if startX>math.max(4,w-12) then startX=3;startY=startY+1 end
 if startY>=h-5 then
  UI.header('DOSSIER / INPUT')
  startX,startY=3,7
 end
 term.setCursorPos(startX,startY)
 local value,cursor='',1
 local candidates,chosen={},0
 local nav=false;local action=1
 local mask=opts.mask
 local function refresh()
  w,h=term.getSize()
  local available=math.max(1,w-startX+1)
  local shown=mask and string.rep('*',#value) or value
  local scroll=math.max(0,cursor-available)
  term.setBackgroundColor(colors.black)
  term.setCursorPos(startX,startY)
  term.write(string.rep(' ',available))
  term.setCursorPos(startX,startY)
  term.setTextColor(colors.white)
  term.write(shown:sub(scroll+1,scroll+available))
  if h>=7 then
   local y=h-3
   term.setCursorPos(1,y);term.setBackgroundColor(colors.black)
   term.write(string.rep(' ',w))
   term.setCursorPos(1,y)
   if nav then
    term.setTextColor(action==1 and colors.yellow or colors.gray)
    term.write(action==1 and '[ BACK ]' or '  BACK  ')
    term.setTextColor(action==2 and colors.red or colors.gray)
    term.write(action==2 and '  [ EXIT ]' or '    EXIT  ')
   elseif #candidates>0 then
    term.setTextColor(colors.yellow)
    local bits={}
    for i=1,math.min(3,#candidates) do
     local text=tostring(candidates[i]):gsub('[\r\n]',' ')
     bits[#bits+1]=(i==chosen and '['..text..']' or text)
    end
    term.write(('TAB: '..table.concat(bits,'  ')):sub(1,w))
   else
    term.setTextColor(colors.gray)
    term.write('TAB SUGGESTIONS  |  F2 BACK / EXIT')
   end
  end
  term.setCursorPos(math.min(w,startX+cursor-1-scroll),startY)
  term.setCursorBlink(not nav)
 end
 local function reset() candidates={};chosen=0 end
 while true do
  refresh()
  local e,k=os.pullEvent()
  if e=='char' then
   if nav then
    if k:lower()=='a' then action=1 elseif k:lower()=='d' then action=2 end
   else
    value=value:sub(1,cursor-1)..k..value:sub(cursor)
    cursor=cursor+#k;reset()
   end
  elseif e=='paste' and not nav then
   value=value:sub(1,cursor-1)..k..value:sub(cursor)
   cursor=cursor+#k;reset()
  elseif e=='key' then
   if k==keys.f2 then nav=not nav;reset()
   elseif nav then
    if k==keys.left or k==keys.a then action=1
    elseif k==keys.right or k==keys.d then action=2
    elseif k==keys.escape then nav=false
    elseif k==keys.enter or k==keys.numPadEnter then
     term.setCursorBlink(false)
     return nil,action==1 and 'back' or 'exit'
    end
   elseif k==keys.tab then
    if type(completion)=='function' and not mask then
     if #candidates==0 then
      local ok,result=pcall(completion,value)
      if ok and type(result)=='table' then
       local seen={}
       for _,suffix in ipairs(result) do
        if type(suffix)=='string' and suffix~='' then
         local full=value..suffix
         if not seen[full] then candidates[#candidates+1]=full;seen[full]=true end
        end
       end
      end
      chosen=#candidates>0 and 1 or 0
     else chosen=chosen%#candidates+1 end
     if chosen>0 then
      value=candidates[chosen];cursor=#value+1
      -- Keep candidates visible for cycling; next edit resets them.
     end
    end
   elseif k==keys.enter or k==keys.numPadEnter then
    term.setCursorBlink(false)
    term.setCursorPos(1,math.min(h-4,startY+1))
    print()
    return (value=='' and default~=nil) and default or value
   elseif k==keys.backspace and cursor>1 then
    value=value:sub(1,cursor-2)..value:sub(cursor);cursor=cursor-1;reset()
   elseif k==keys.delete then
    value=value:sub(1,cursor-1)..value:sub(cursor+1);reset()
   elseif k==keys.left then cursor=math.max(1,cursor-1);reset()
   elseif k==keys.right then cursor=math.min(#value+1,cursor+1);reset()
   elseif k==keys.home then cursor=1;reset()
   elseif k==keys['end'] then cursor=#value+1;reset()
   end
  end
 end
end

function UI.pause()
  term.setTextColor(colors.gray);print('');print('Press ENTER to continue...');read()
end
return UI
]====]
files['lib/update_manager.lua']=[====[-- OBLIVIO 6.0 updater: check only, never execute downloads automatically.
local M={}
local settings='data/update_source.txt'
local status='data/update_status.txt'
local function save(path,s)
 if not fs.exists('data') then fs.makeDir('data') end
 local f=fs.open(path,'w');if not f then return false end
 f.write(s);f.close();return true
end
local function load(path)
 if not fs.exists(path) then return nil end
 local f=fs.open(path,'r');if not f then return nil end
 local s=f.readAll();f.close();return s
end
local function id(s)
 s=tostring(s or ''):match('^%s*(.-)%s*$')
 return s:match('^[%w]+$') and s or nil
end
function M.source()return id(load(settings))end
function M.setSource(s)
 s=id(s);if not s then return false end
 return save(settings,s)
end
local function fetch(pasteId)
 if not http or not http.get then return nil,'HTTP disabled in ComputerCraft config' end
 local ok,res=pcall(http.get,'https://pastebin.com/raw/'..pasteId,nil,true)
 if not ok or not res then return nil,'Pastebin unreachable / HTTP blocked' end
 local code=res.getResponseCode and res.getResponseCode() or 200
 if code~=200 then res.close();return nil,'HTTP '..tostring(code) end
 local body=res.readAll();res.close()
 if not body or #body>240000 then return nil,'Empty or oversized response' end
 return body
end
function M.check()
 local src=M.source();if not src then return nil,'Set the manifest Pastebin ID first' end
 local body,err=fetch(src);if not body then return nil,err end
 local version,patch=body:match('^%s*OBLIVIO_VERSION%s*=%s*([%d%.]+)%s*INSTALLER_ID%s*=%s*([%w]+)')
 if not version or not patch then return nil,'Invalid manifest format' end
 local result={version=version,paste=patch,current='6.0',new=tonumber(version)>6.0}
 save(status,version..'|'..patch..'|'..tostring(os.epoch('utc')))
 return result
end
function M.last()
 local v,p,t=tostring(load(status) or ''):match('^([^|]+)|([^|]+)|([^|]+)')
 if v then return {version=v,paste=p,checked=t,new=(tonumber(v) or 0)>6.0} end
end
function M.download(pasteId)
 pasteId=id(pasteId);if not pasteId then return nil,'Invalid Pastebin ID' end
 local body,err=fetch(pasteId);if not body then return nil,err end
 if #body<100 or not body:find('OBLIVIO',1,true) then return nil,'Installer signature not found' end
 local path='oblivio_update_candidate.lua'
 local f=fs.open(path,'w');if not f then return nil,'Cannot save update candidate' end
 f.write(body);f.close()
 return path
end
return M
]====]
files['lib/version_cleanup.lua']=[====[-- OBLIVIO OS 6.1 / Storage and Version Manager
-- Strictly manual cleanup. No background deletion.
local M={}
local function protected(path)
 local p=path:lower():gsub('^/','')
 if p:find('/',1,true) then return true end
 if p=='startup' or p=='startup.lua' or p=='config.lua' or p=='central.lua' or p=='dashboard.lua' or p=='secondary.lua' or p=='pocket.lua' then return true end
 if p=='oblivio_backup.lua' or p=='oblivio_backup_manager.lua' or p=='oblivio_backup.cfg' or p=='oblivio_backup_enable_auto.lua' then return true end
 if p:match('^oblivio_backup') or p:match('^oblivio_snapshots') then return true end
 if p=='lockdown_outputs' or p=='rom' or p=='disk' then return true end
 return false
end
local function classify(p)
 if protected(p) or fs.isDir(p) then return nil end
 local low=p:lower()
 if low:match('%.pre[%w_%-]*$') or low:match('%.pre%-[%w_%-]+$') then return 'ROLLBACK COPY' end
 if low:match('%.%d%d?stage$') or low:match('%.lockstage$') then return 'STAGING FILE' end
 if low:match('^oblivio%d[%w_%-]*%.lua$') or low:match('^oblivio_os_[%w_%-]+%.lua$') then return 'OLD INSTALLER' end
 if low=='unique.lua' or low=='blackseal.lua' or low=='lockdown.lua' or low=='atualizar.lua' or low=='atualizar_logo.lua' then return 'UPDATE SCRIPT' end
 if low=='oblivio_update_candidate.lua' then return 'DOWNLOADED UPDATE' end
 return nil
end
local function fmt(n)
 n=tonumber(n) or 0
 if n>=1024 then return string.format('%.1f KiB',n/1024) end
 return tostring(n)..' B'
end
local function scan()
 local result={}
 for _,p in ipairs(fs.list('/')) do
  local kind=classify(p)
  if kind then result[#result+1]={path=p,kind=kind,size=fs.getSize(p)} end
 end
 table.sort(result,function(a,b) return a.size>b.size end)
 return result
end
local function info(ui,entry)
 ui.block({
  {text='FILE: '..entry.path,color=colors.yellow},
  {text='CLASS: '..entry.kind},
  {text='SIZE: '..fmt(entry.size)},
  {text='This file is NOT used by the running program only if it is an old installer or recovery copy.'},
  {text='Recovery copies may be needed to undo a broken update.'},
  {text='Deletion is permanent. No automatic cleanup.'}
 },'STORAGE / FILE REVIEW')
end
local function deleteOne(ui,entry)
 if not fs.exists(entry.path) or fs.isDir(entry.path) or protected(entry.path) or not classify(entry.path) then
  ui.block({{text='FILE CHANGED OR PROTECTED: CANCELLED',color=colors.red}},'STORAGE GUARD');return
 end
 info(ui,entry)
 local action=ui.menu('DELETE '..entry.path..'?',{'NO / KEEP FILE','YES / DELETE PERMANENTLY'})
 if action~=2 then return end
 ui.header('CONFIRM PERMANENT DELETION')
 ui.center(7,entry.path,colors.yellow)
 ui.center(9,'TYPE DELETE TO CONFIRM',colors.red)
 term.setCursorPos(3,11)
 local word=read()
 if word~='DELETE' then return end
 if protected(entry.path) or not classify(entry.path) or fs.isDir(entry.path) then return end
 local ok,err=pcall(fs.delete,entry.path)
 if ok and not fs.exists(entry.path) then
  ui.block({{text='DELETED: '..entry.path,color=colors.lime},{text='RECLAIMED: '..fmt(entry.size)}},'STORAGE / COMPLETE')
 else
  ui.block({{text='DELETE FAILED: '..tostring(err),color=colors.red}},'STORAGE / ERROR')
 end
end
function M.menu(ui)
 while true do
  local entries=scan()
  local total=0
  for _,e in ipairs(entries) do total=total+e.size end
  local opts={'SCAN / REFRESH  |  '..#entries..' CANDIDATES  |  '..fmt(total),'STORAGE SUMMARY'}
  for _,e in ipairs(entries) do
   opts[#opts+1]=e.path..' ['..fmt(e.size)..']'
  end
  opts[#opts+1]='RETURN'
  local n=ui.menu('ADMIN / VERSION CLEANUP',opts)
  if not n or n==#opts then return end
  if n==2 then
   local free=fs.getFreeSpace('/')
   local cap=fs.getCapacity and fs.getCapacity('/') or nil
   ui.block({
    {text='AVAILABLE SPACE: '..(type(free)=='number' and fmt(free) or tostring(free))},
    {text='CAPACITY: '..(type(cap)=='number' and fmt(cap) or 'UNKNOWN')},
    {text='CANDIDATES: '..#entries},
    {text='POTENTIALLY RECLAIMABLE: '..fmt(total)},
    {text='Protected: active OS, data/, lib/, configs, backup nodes.'},
    {text='All cleanup requires manual confirmation.'}
   },'STORAGE / SUMMARY')
  elseif n>=3 and n<=#entries+2 then
   deleteOne(ui,entries[n-2])
  end
 end
end
return M
]====]
files['oblivio_backup_manager.lua']=[====[-- OBLIVIO 4.1 / BACKUP MANAGER (CENTRAL ID 40)
-- Uses existing OBLIVIO BACKUP SYSTEM 1.0; does not alter data or startup.
local C=colors
local function cfg()
 if not fs.exists('oblivio_backup.cfg') then return nil end
 local f=fs.open('oblivio_backup.cfg','r');if not f then return nil end
 local ok,t=pcall(textutils.unserialize,f.readAll());f.close()
 return ok and type(t)=='table' and t or nil
end
local function screen(title)
 term.setBackgroundColor(C.black);term.setTextColor(C.white);term.clear()
 local w=term.getSize()
 term.setBackgroundColor(C.red);term.setTextColor(C.white);term.setCursorPos(1,1)
 term.write((' OBLIVIO // BACKUP CONTROL '):sub(1,w)..(' '):rep(math.max(0,w-27)))
 term.setBackgroundColor(C.black);term.setTextColor(C.yellow);term.setCursorPos(2,3);print(title)
 term.setTextColor(C.lightGray)
end
local function pause() print('');print('Pressione ENTER para continuar');read() end
local function runBackup(action)
 if not fs.exists('oblivio_backup.lua') then print('Cliente de backup nao encontrado.');return end
 if action=='restore' then
  print('AVISO: a restauracao substitui arquivos da central.')
  print('Recomendado: backup do mundo pelo administrador.')
  write('Digite ABRIR RESTAURACAO: ')
  if read()~='ABRIR RESTAURACAO' then return end
 end
 shell.run('oblivio_backup.lua',action)
end
while true do
 screen('CENTRAL 40 / STORAGE OPERATIONS')
 local c=cfg()
 print('BACKUP NODE: '..(c and tostring(c.id) or 'NOT CONFIGURED'))
 print('AUTO START: '..(c and 'CONFIGURED' or 'DISABLED'))
 print('FREE SPACE: '..tostring(fs.getFreeSpace('/'))..' bytes')
 print('')
 print('1  EXECUTAR BACKUP AGORA')
 print('2  VERIFICAR CONFIGURACAO')
 print('3  RESTAURAR ULTIMO BACKUP')
 print('4  SAIR')
 write('> ')
 local k=read()
 if k=='1' then screen('MANUAL BACKUP');runBackup('now');pause()
 elseif k=='2' then screen('BACKUP STATUS');print('NODE: '..(c and tostring(c.id) or 'NAO CONFIGURADO'));print('AUTO SERVICE: '..(c and 'STARTUP CONFIGURED' or 'CHECK CONFIG'));print('A lista de snapshots fica no computador 47.');pause()
 elseif k=='3' then screen('RESTORE / DANGER');runBackup('restore');pause()
 elseif k=='4' or k==':back' then break end
end
]====]
files['pocket.lua']=[====[-- OBLIVIO OS 5.4 / MILITARY MOBILE TERMINAL
-- Authenticated CRUD + status + DEFCON + archives + remote infrastructure.
local C=colors
local P='oblivio_v2'
local node=nil
local token=nil
local menu={
  {'status','SYSTEM STATUS'},{'replikas','REPLIKA DOSSIERS'},{'threats','THREAT FILES'},
  {'incidents','INCIDENT REPORTS'},{'korps','KORPS / ENEMY ORG'},{'korps_scientists','KORPS SCIENTISTS'},
  {'personnel','PERSONNEL'},{'projects','PROJECTS'},{'experiments','EXPERIMENTS'},{'missions','MISSIONS'},
  {'archives','ARCHIVES / TRASH'},{'logs','EVENT LOGS'},{'infrastructure','INFRASTRUCTURE'},
  {'defcon','DEFCON / ALERT'}
}
local alertText,alertAt=nil,0
local function noteAlert(m)
  if type(m)=='table' and m.action=='ALERT' then
    alertText=tostring(m.text or 'ALERT'):sub(1,40);alertAt=os.clock()
    return true
  end
  return false
end
local locked={archives=true,logs=true,infrastructure=true,status=true,defcon=true}
local function modem()
  for _,n in ipairs(peripheral.getNames()) do
    if peripheral.hasType(n,'modem') and peripheral.call(n,'isWireless') then
      rednet.open(n);return true
    end
  end
  return false
end
local function draw(title,lines,footer)
  local w,h=term.getSize()
  term.setBackgroundColor(C.black);term.setTextColor(C.white);term.clear()
  local function bar(y,text,bg,fg)
    term.setBackgroundColor(bg);term.setTextColor(fg)
    term.setCursorPos(1,y);term.write((' '):rep(w))
    term.setCursorPos(2,y);term.write(tostring(text):sub(1,math.max(0,w-2)))
  end
  bar(1,'OBLIVIO OS / FIELD UNIT',C.red,C.white)
  if alertText and os.clock()-alertAt<90 then bar(2,'! '..alertText,C.red,C.white)
  else bar(2,'NODE '..tostring(node or '--')..'  |  SECURE LINK',C.gray,C.white) end
  term.setBackgroundColor(C.black)
  term.setTextColor(C.orange);term.setCursorPos(1,4)
  term.write(('> '..tostring(title)):sub(1,w))
  term.setTextColor(C.gray);term.setCursorPos(1,5);term.write(('-'):rep(w))
  local y=6
  for _,entry in ipairs(lines or {}) do
    if y>=h-2 then break end
    local s=type(entry)=='table' and tostring(entry.text or '') or tostring(entry)
    local fg=type(entry)=='table' and entry.color or C.lightGray
    term.setCursorPos(1,y);term.setTextColor(fg or C.lightGray)
    term.write(s:sub(1,w));y=y+1
  end
  term.setTextColor(C.gray);term.setCursorPos(1,h-1);term.write(('-'):rep(w))
  term.setTextColor(C.yellow);term.setCursorPos(1,h)
  term.write(tostring(footer or 'Q BACK'):sub(1,w))
  term.setTextColor(C.white)
end
local function message(title,body)
  draw(title,{tostring(body or '')},'PRESS ANY KEY')
  os.pullEvent('key')
end
local function prompt(title,caption,default,masked)
  draw(title,{caption or '',default and ('CURRENT: '..tostring(default):sub(1,25)) or '', '', 'NEW VALUE:'},'ENTER SAVE | :BACK')
  local _,h=term.getSize()
  term.setCursorPos(1,math.min(9,h-3))
  local s=read(masked and '*' or nil)
  if s==':back' or s==':cancel' then return nil end
  if s=='' and default~=nil then return tostring(default) end
  return s
end
local function oneLine(v)
  local s=tostring(v):gsub('[\r\n]',' ')
  return s
end
local function choose(title,options)
  if #options==0 then message(title,'NO ENTRIES');return nil end
  local selected,offset=1,0
  while true do
    local w,h=term.getSize();local capacity=math.max(2,h-9)
    if selected<=offset then offset=selected-1 end
    if selected>offset+capacity then offset=selected-capacity end
    local lines={{text=string.format('INDEX %02d/%02d',selected,#options),color=C.gray}}
    for i=offset+1,math.min(#options,offset+capacity) do
      local s=oneLine(options[i])
      lines[#lines+1]={text=(i==selected and '> ' or '  ')..s:sub(1,w-2),
        color=i==selected and C.yellow or C.lightGray}
    end
    draw(title,lines,'W/S MOVE ENTER | Q BACK')
    local e,k,m2,proto=os.pullEvent()
    if e=='rednet_message' then
      if proto==P then noteAlert(m2) end
    elseif e=='key' then
      if k==keys.up then selected=math.max(1,selected-1)
      elseif k==keys.down then selected=math.min(#options,selected+1)
      elseif k==keys.enter or k==keys.space then return selected
      elseif k==keys.escape then return nil end
    elseif e=='char' then
      k=k:lower()
      if k=='w' then selected=math.max(1,selected-1)
      elseif k=='s' then selected=math.min(#options,selected+1)
      elseif k=='q' then return nil end
    end
  end
end
local function request(payload,timeout)
  if not node then return nil,'Not connected' end
  payload=payload or {};payload.token=token
  rednet.send(node,payload,P)
  local untilTime=os.clock()+(timeout or 7)
  while os.clock()<untilTime do
    local id,m=rednet.receive(P,math.max(0,untilTime-os.clock()))
    noteAlert(m)
    if id==node and type(m)=='table' and (m.action=='MOBILE_RESULT' or m.action=='MOBILE_CHALLENGE_RESULT' or m.action=='MOBILE_LOGIN_RESULT') then
      if m.ok==false then return nil,m.error or 'Request rejected' end
      return m
    end
  end
  return nil,'Central timed out'
end
local function connect()
  draw('CONNECTING',{'SEARCHING CENTRAL...'},'PLEASE WAIT')
  rednet.broadcast({action='HELLO'},P)
  local untilTime=os.clock()+5
  while os.clock()<untilTime do
    local id,m=rednet.receive(P,math.max(0,untilTime-os.clock()))
    if id and type(m)=='table' and m.action=='WELCOME' then node=id;return true end
  end
  return false
end
local function login()
  local challenge,err=request({action='MOBILE_CHALLENGE'})
  if not challenge then message('LOGIN ERROR',err);return false end
  local pass=prompt('CLASSIFIED ACCESS','ENTER VAULT PASSWORD',nil,true)
  if not pass then return false end
  local Secure=dofile('lib/secure.lua')
  local proof=Secure.proof(pass,challenge.salt,challenge.rounds,challenge.nonce)
  pass=nil
  local result,why=request({action='MOBILE_LOGIN',proof=proof},12)
  if not result then message('ACCESS DENIED',why);return false end
  token=result.token
  return true
end
local function saveRecord(kind,id,record)
  local ok,why=request({action='MOBILE_DATA',op='update',kind=kind,id=id,record=record})
  message('SAVE RESULT',ok and 'SAVED' or why)
end
local function details(kind,id)
  while true do
    local response,err=request({action='MOBILE_DATA',op='read',kind=kind,id=id})
    if not response then message('READ FAILED',err);return end
    local record=response.data or {}
    local keysList={}
    for k in pairs(record) do keysList[#keysList+1]=k end
    local order={'name','codename','model','serial','faction','alignment','status','threat',
      'threat_level','abilities','behavior','weaknesses','equipment','location','last_contact',
      'handler','classification','department','rank','clearance','description','owner',
      'impact','protocol','notes','id','created','updated','content'}
    local priority={}
    for i,k in ipairs(order) do priority[k]=i end
    table.sort(keysList,function(a,b)
      local x,y=priority[a] or 999,priority[b] or 999
      if x~=y then return x<y end
      return tostring(a)<tostring(b)
    end)
    local opts={}
    for _,k in ipairs(keysList) do
      local v=record[k]
      if type(v)=='table' then v=textutils.serialize(v):gsub('%s+',' ') end
      local label=tostring(k):upper():gsub('_',' ')
      opts[#opts+1]=label..'  /  '..oneLine(v):sub(1,60)
    end
    local editable=kind~='archives' and kind~='logs'
    if editable then
      opts[#opts+1]='[ EDIT FIELD ]'
      opts[#opts+1]='[ ADD NEW FIELD ]'
      opts[#opts+1]='[ DELETE DOSSIER ]'
    end
    local i=choose('FILE: '..tostring(record.name or record.codename or id),opts)
    if not i then return end
    if i<=#keysList then
      local k=keysList[i]
      local val=record[k]
      local textValue=type(val)=='table' and textutils.serialize(val) or tostring(val)
      local w,h=term.getSize();local per=math.max(5,h-7)
      local lines={}
      for line in (textValue..'\n'):gmatch('(.-)\n') do
        if line=='' then lines[#lines+1]=' ' else
          for j=1,#line,w do lines[#lines+1]=line:sub(j,j+w-1) end
        end
      end
      local start=1
      while true do
        local visible={}
        for j=start,math.min(#lines,start+per-1) do visible[#visible+1]=lines[j] end
        draw(tostring(k):upper(),visible,'W/S SCROLL Q BACK')
        local e,key=os.pullEvent()
        if e=='key' and key==keys.up then start=math.max(1,start-1)
        elseif e=='key' and key==keys.down then start=math.min(math.max(1,#lines-per+1),start+1)
        elseif e=='char' and key:lower()=='w' then start=math.max(1,start-1)
        elseif e=='char' and key:lower()=='s' then start=math.min(math.max(1,#lines-per+1),start+1)
        elseif (e=='key' and key==keys.escape) or (e=='char' and key:lower()=='q') then break end
      end
    elseif editable and i==#keysList+1 then
      local choices={}
      for _,k in ipairs(keysList) do if k~='id' and k~='created' and k~='updated' then choices[#choices+1]=k end end
      local j=choose('EDIT FIELD',choices)
      if j then
        local k=choices[j]
        local old=record[k]
        if type(old)=='table' then
          message('NOT EDITABLE','COMPLEX FIELD - USE CENTRAL')
        else
          local v=prompt('EDIT '..k:upper(),'NEW VALUE',old)
          if v~=nil then
            if k=='threat' and (not tonumber(v) or tonumber(v)<0 or tonumber(v)>5) then
              message('INVALID','THREAT MUST BE 0-5')
            else
              record[k]=v
              saveRecord(kind,id,record)
            end
          end
        end
      end
    elseif editable and i==#keysList+2 then
      local k=prompt('NEW FIELD','FIELD NAME')
      if k and k:match('^[%w_]+$') and #k<=40 and k~='id' and k~='created' and k~='updated' then
        local v=prompt('FIELD VALUE',k)
        if v~=nil then
          record[k]=v
          saveRecord(kind,id,record)
        end
      end
    elseif editable and i==#keysList+3 then
      local confirmation=prompt('DELETE FILE','TYPE DELETE TO CONFIRM')
      if confirmation=='DELETE' then
        local ok,why=request({action='MOBILE_DATA',op='delete',kind=kind,id=id})
        message('DELETE RESULT',ok and 'MOVED TO ARCHIVES' or why)
        if ok then return 'deleted' end
      end
    end
  end
end
local function browse(kind)
  local query=''
  local searchable=not locked[kind]
  while true do
    local response,err=request({action='MOBILE_DATA',op='list',kind=kind,query=query})
    if not response then message('NETWORK ERROR',err);return end
    local records=response.data or {}
    local options={}
    for _,r in ipairs(records) do options[#options+1]=tostring(r.name or r.id)..(r.status and (' ['..r.status..']') or '') end
    local searchIndex,createIndex=nil,nil
    if searchable then options[#options+1]='[ SEARCH / FILTER ]';searchIndex=#options end
    if not locked[kind] then options[#options+1]='[ CREATE NEW FILE ]';createIndex=#options end
    if #options==0 then options[1]='[ NO RECORDS ]' end
    local title=kind:upper()..' / '..#records..(query~='' and (' / '..query) or '')
    local index=choose(title,options)
    if not index then return end
    if index<=#records then
      local r=records[index]
      if kind=='infrastructure' or kind=='defcon' then
        local confirm=prompt(kind=='defcon' and 'SET ALERT LEVEL' or 'REMOTE CONTROL','TYPE YES: '..tostring(r.name))
        if confirm=='YES' then
          local ok,why=request({action='MOBILE_DATA',op='toggle',kind=kind,id=r.id})
          message('CONTROL',ok and 'COMMAND EXECUTED' or why)
        end
      elseif kind~='status' then
        details(kind,r.id)
      end
    elseif index==searchIndex then
      local q=prompt('SEARCH','NAME / STATUS / LOCATION (BLANK = ALL)')
      if q~=nil then query=q end
    elseif index==createIndex then
      local name=prompt('NEW DOSSIER','NAME / CODENAME')
      if name and name~='' then
        local record={name=name,status='NEW'}
        local ok,why=request({action='MOBILE_DATA',op='create',kind=kind,record=record})
        if ok then details(kind,ok.id) else message('CREATE FAILED',why) end
      end
    end
  end
end
local function main()
  if not modem() then message('NO WIRELESS MODEM','ATTACH MODEM');return end
  if not connect() then message('OFFLINE','CENTRAL NOT FOUND');return end
  if not login() then return end
  local labels={}
  for i,m in ipairs(menu) do labels[i]=m[2] end
  while true do
    local i=choose('COMMAND / '..node,labels)
    if not i then return end
    browse(menu[i][1])
  end
end
local ok,err=pcall(main)
if not ok then message('POCKET ERROR',tostring(err)) end
term.setBackgroundColor(C.black);term.setTextColor(C.white);term.clear();term.setCursorPos(1,1)
]====]
files['secondary.lua']=[====[-- OBLIVIO OS 6.2 STABLE / SECONDARY INTELLIGENCE NODE
-- Read-only portrait monitor: alert state, threat bar and live operational ticker.
local C=colors
local PersonnelDisplay=dofile('lib/personnel_display.lua')
local Tactical=dofile('lib/tactical_display.lua')
local Data=dofile('lib/data.lua')
local Control=dofile('lib/control.lua')
local Alert=dofile('lib/alert.lua')
local Log=dofile('lib/log.lua')
local UI=dofile('lib/ui.lua')
local cfg=dofile('config.lua')
local mon=dofile('lib/displays.lua').get('secondary')
if not mon then return end
pcall(function() mon.setTextScale(0.5) end)
local start=os.clock()
local publicCats={SENSOR=true,DEFCON=true,LOCKDOWN=true,SYSTEM=true,CONTROL=true,REMOTE_CONTROL=true,MOBILE_CONTROL=true}
local cache={}
local function cached(key,ttl,fn,default)
 local e=cache[key];local now=os.clock()
 if e and now-e.t<ttl then return e.v end
 local ok,v=pcall(fn)
 if not ok or v==nil then v=e and e.v or default end
 cache[key]={t=now,v=v}
 return v
end
local function intel()
 return cached('intel',8,function()
  local highest,hostile,open,count=0,0,0,{}
  for _,kind in ipairs({'replikas','threats','incidents'}) do
   local list=Data.list(kind)
   count[kind]=#list
   for _,r in ipairs(list) do
    local lv=tonumber(r.threat or r.threat_level)
    if lv then highest=math.max(highest,math.min(5,math.max(0,math.floor(lv)))) end
    if kind=='replikas' and tostring(r.alignment or ''):upper()=='HOSTILE' then hostile=hostile+1 end
    if kind=='incidents' then
     local s=tostring(r.status or ''):upper()
     if s~='CLOSED' and s~='RESOLVED' and s~='CONTAINED' then open=open+1 end
    end
   end
  end
  return {highest=highest,hostile=hostile,open=open,count=count}
 end,{highest=0,hostile=0,open=0,count={}})
end
local function events()
 return cached('events',3,function()
  local out={}
  local entries=Log.readLast(150)
  for i=#entries,1,-1 do
   local time,cat,msg=entries[i]:match('^%S+ (%S+) | (%S+) | (.*)$')
   if cat and publicCats[cat] then out[#out+1]={time=time:sub(1,5),cat=cat,msg=msg} end
   if #out>=12 then break end
  end
  return out
 end,{})
end
-- Read-only mission priority feed: never changes mission records.
local function priorityMissions()
 return cached('priority_missions',6,function()
  local out={}
  for _,m in ipairs(Data.list('missions')) do
   local lv=tonumber(m.threat or m.threat_level) or 0
   local status=tostring(m.status or ''):upper()
   if lv>=3 and status~='COMPLETE' and status~='COMPLETED' and status~='FAILED' and status~='ABORTED' and status~='CANCELLED' and status~='CANCELED' then
    out[#out+1]={level=math.min(5,math.floor(lv)),name=tostring(m.name or m.id or 'UNNAMED'),objective=tostring(m.objective or 'OBJECTIVE NOT REGISTERED'),status=status}
   end
  end
  table.sort(out,function(a,b) if a.level~=b.level then return a.level>b.level end return a.name<b.name end)
  return out
 end,{})
end
local function draw()
 local w,h=mon.getSize()
 local level=Alert.get();local info=Alert.levels()[level];local dc=info.color
 local flash=level>=4 and (math.floor(os.clock())%2==0)
 local function put(y,s,fg,bg,center)
  if y<1 or y>h then return end
  s=tostring(s or '')
  local x=center and math.max(1,math.floor((w-#s)/2)+1) or 1
  mon.setBackgroundColor(bg or C.black);mon.setTextColor(fg or C.white)
  mon.setCursorPos(x,y);mon.write(s:sub(1,math.max(0,w-x+1)))
 end
 local function bar(y,s,bg,fg)
  if y>h then return end
  mon.setBackgroundColor(bg);mon.setCursorPos(1,y);mon.write((' '):rep(w))
  put(y,s,fg or C.white,bg,true)
 end
 local st=intel()
 local okS,sensors=pcall(Control.readSensors,cfg.sensors or {})
 sensors=okS and type(sensors)=='table' and sensors or {}
 local sensorCount,alerts=0,0
 for _,v in pairs(sensors) do sensorCount=sensorCount+1;if v then alerts=alerts+1 end end
 mon.setBackgroundColor(C.black);mon.clear()
 bar(1,'OBLIVIO OS',flash and C.white or C.red,C.white)
 put(2,'INTEL / NODE 02',C.lightGray,nil,true)
 bar(4,'DEFCON '..level..' '..info.name,C.red,C.white)
 bar(6,alerts>0 and 'SENSOR ALERT' or 'SYSTEM SECURE',alerts>0 and C.red or C.gray,C.white)
 put(8,'MAX FILE THREAT',C.lightGray,nil,true)
 put(9,string.format('LEVEL %02d / 05',st.highest),st.highest>=5 and C.red or st.highest>=4 and C.orange or st.highest>=3 and C.yellow or C.lime,nil,true)
 if w>=6 then UI.bar(2,10,w-2,st.highest,5,st.highest>=4 and C.red or C.orange,mon) end
 put(12,'REPLIKAS: '..(st.count.replikas or 0),C.white)
 put(13,'HOSTILES: '..st.hostile,st.hostile>0 and C.orange or C.lime)
 put(14,'THREATS: '..(st.count.threats or 0),C.white)
 put(15,'INCIDENTS: '..(st.count.incidents or 0),C.white)
 put(16,'OPEN: '..st.open,st.open>0 and C.yellow or C.lime)
 put(17,'SENSORS: '..sensorCount..' / '..alerts..' !',alerts>0 and C.red or C.white)
 local y=19
 local pm=priorityMissions()
 bar(y,'PRIORITY MISSIONS / L3-L5',C.red,C.white);y=y+2
 if #pm==0 then put(y,'NO HIGH-THREAT MISSIONS',C.lime);y=y+2 end
 local limit=math.max(y,math.min(h-13,math.max(23,math.floor(h*0.64))))
 for _,m in ipairs(pm) do
  if y+2>=limit then break end
  local fg=m.level>=4 and C.red or C.orange
  put(y,'[L'..m.level..'] '..m.name,fg);y=y+1
  put(y,' OBJ: '..m.objective,C.lightGray);y=y+1
  put(y,' '..m.status,C.gray);y=y+1
 end
 if y<limit-2 then
  put(y,'-- SECURITY EVENTS --',C.red,nil,true);y=y+1
  for _,e in ipairs(events()) do
   if y>=limit then break end
   local col=(e.cat=='SENSOR' or e.cat=='LOCKDOWN') and C.red or C.lightGray
   put(y,e.time..' '..e.cat:sub(1,6),col);y=y+1
  end
 end
 -- Dedicated animated telemetry panel in previously unused bottom area.
 local sec=math.floor(os.clock()-start)
 local base=math.max(19,h-10)
 bar(base,'-- NODE TELEMETRY --',C.red,C.white)
 put(base+1,'KORPS: '..Data.count('korps'),C.lightGray)
 put(base+2,'SCIENTISTS: '..Data.count('korps_scientists'),C.lightGray)
 put(base+3,'CENTRAL: '..tostring(cfg.central_id or 40),C.lightGray)
 put(base+4,'LINK: MONITORING',C.lime)
 put(base+5,'UPTIME '..string.format('%02d:%02d',math.floor(sec/3600),math.floor(sec/60)%60),C.white)
 local cells=math.max(1,w-2)
 local step=math.floor(os.clock()*2)%cells
 put(base+7,'['..string.rep('-',step)..'>'..string.rep('-',cells-step-1)..']',C.red)
 put(base+8,'SECURE DATA NODE',C.gray,nil,true)
 bar(h,string.format('OS 5.4  UP %02d:%02d',math.floor(sec/3600),math.floor(sec/60)%60),C.red,C.white)
end

-- OBLIVIO 6.0 / alternate display channels
local Modes=dofile('lib/display_modes.lua')
local bootAt=os.clock()
local function alternateView(mode)
 if mode=='COMMAND' then return false end
 local w,h=mon.getSize()
 local C=colors
 local tick=math.floor(os.clock()*2)
 local function line(x,y,t,fg,bg,width)
  if y<1 or y>h or x>w then return end
  x=math.max(1,x);width=math.min(width or (w-x+1),w-x+1)
  if width<1 then return end
  mon.setCursorPos(x,y);mon.setBackgroundColor(bg or C.black);mon.setTextColor(fg or C.lightGray)
  mon.write(tostring(t or ''):sub(1,width))
 end
 local function fill(x,y,width,fg,ch)
  line(x,y,string.rep(ch or ' ',math.max(0,width)),fg,C.black,width)
 end
 local function rule(y,fg)
  fill(1,y,w,fg or C.red,'-')
 end
 local function box(x,y,bw,bh,title,color)
  if bw<6 or bh<4 then return end
  line(x,y,'+'..string.rep('-',bw-2)..'+',color)
  for yy=y+1,y+bh-2 do
   line(x,yy,'|',color);line(x+bw-1,yy,'|',color)
  end
  line(x,y+bh-1,'+'..string.rep('-',bw-2)..'+',color)
  line(x+2,y,' '..title..' ',color)
 end
 local function meter(x,y,bw,n,cap,color)
  bw=math.max(1,bw)
  local filled=math.floor(bw*math.min(1,math.max(0,n/math.max(1,cap))))
  line(x,y,string.rep('#',filled)..string.rep('.',bw-filled),color)
 end
 local function count(kind)
  local ok,n=pcall(Data.count,kind)
  return ok and tonumber(n) or 0
 end
 local def=Alert.get()
 mon.setBackgroundColor(C.black);mon.clear()
 line(1,1,string.rep(' ',w),C.white,C.red)
 line(2,1,'OBLIVIO OS 6.0 // '..mode,C.white,C.red)
 line(math.max(1,w-12),1,'DEFCON '..tostring(def),C.white,C.red)
 rule(2,C.red)
 local wide=w>=55
 local cx=math.floor(w/2)
 if mode=='TACTICAL' then
  line(2,4,'TACTICAL OPERATIONS // ACTIVE SECTOR',C.red)
  if wide then
   local rw=math.min(31,math.floor(w*.38));local rh=math.min(27,h-12)
   box(2,6,rw,rh,'RADAR / SWEEP',C.red)
   local rx=2+math.floor(rw/2);local ry=6+math.floor(rh/2)
   for r=1,math.min(math.floor((rw-4)/2),math.floor((rh-4)/2)) do
    local yy=ry-r
    line(rx-r,yy,'+',C.gray);line(rx+r,yy,'+',C.gray)
    line(rx-r,ry+r,'+',C.gray);line(rx+r,ry+r,'+',C.gray)
   end
   line(rx,ry,'X',C.lime)
   local radius=math.max(2,math.min(10,math.floor((rw-5)/2)))
   local a=tick%8
   local dx=({radius,radius,0,-radius,-radius,-radius,0,radius})[a+1]
   local dy=({0,-3,-5,-3,0,3,5,3})[a+1]
   line(rx+dx,ry+dy,'*',C.orange)
   local xx=rw+4;local right=w-xx-1
   box(xx,6,right,math.min(rh,16),'OPERATIONAL STATUS',C.red)
   line(xx+2,9,'MISSIONS    '..count('missions'),C.white)
   line(xx+2,12,'THREATS     '..count('threats'),C.orange)
   line(xx+2,15,'INCIDENTS   '..count('incidents'),C.white)
   if rh>17 then
    box(xx,23,right,math.min(10,h-29),'TACTICAL SIGNAL',C.red)
    for i=1,math.min(5,h-30) do meter(xx+2,24+i,math.max(3,right-5),(tick*3+i*11)%100,100,C.orange) end
   end
  else
   line(2,6,'RADAR SCAN',C.orange)
   for i=1,9 do
    local r=(tick+i)%9
    line(2,7+i,'|'..string.rep('.',r)..'*',i==5 and C.red or C.gray)
   end
   line(2,19,'MISSIONS '..count('missions'),C.white)
   line(2,21,'THREATS '..count('threats'),C.orange)
   line(2,23,'INCIDENTS '..count('incidents'),C.white)
  end
 elseif mode=='RESEARCH' then
  line(2,4,'RESEARCH DIVISION // ANALYTICAL CORE',C.cyan)
  local vals={{'PROJECTS',count('projects')},{'EXPERIMENTS',count('experiments')},{'PERSONNEL',count('personnel')},{'SCIENTISTS',count('korps_scientists')}}
  if wide then
   local gap=2;local bw=math.floor((w-8)/2)
   for i,v in ipairs(vals) do
    local x=2+((i-1)%2)*(bw+gap);local y=7+math.floor((i-1)/2)*13
    box(x,y,bw,11,v[1],C.cyan)
    line(x+3,y+3,'REGISTERED: '..v[2],C.white)
    meter(x+3,y+6,bw-7,v[2],math.max(10,v[2]+5),C.cyan)
    line(x+3,y+8,'ANALYSIS '..string.rep('.',tick%6),C.lightBlue)
   end
   local graphY=math.min(h-8,35)
   if graphY>31 then
    line(3,graphY,'LIVE SPECTRAL ANALYSIS',C.cyan)
    for j=1,math.min(w-8,80) do
     local v=math.floor(2+2*math.sin((j+tick)/5))
     line(3+j,graphY+v,'*',C.lightBlue)
    end
   end
  else
   for i,v in ipairs(vals) do
    local y=6+(i-1)*5
    line(2,y,v[1],C.cyan)
    line(2,y+1,'TOTAL '..v[2],C.white)
    meter(2,y+2,w-4,v[2],math.max(10,v[2]+5),C.lightBlue)
   end
   line(2,28,'LAB LINK ACTIVE',C.cyan)
  end
 elseif mode=='INTELLIGENCE' then
  line(2,4,'INTELLIGENCE // SIGNAL INTERCEPT',C.orange)
  local vals={{'KORPS',count('korps')},{'REPLIKAS',count('replikas')},{'THREATS',count('threats')},{'INCIDENTS',count('incidents')}}
  if wide then
   local left=math.floor(w*.44)
   box(2,6,left,math.min(h-12,29),'THREAT REGISTRY',C.orange)
   for i,v in ipairs(vals) do
    local y=8+(i-1)*5
    line(5,y,string.format('%-13s %03d',v[1],v[2]),i==3 and C.red or C.white)
    meter(5,y+2,left-8,v[2],math.max(10,v[2]+7),C.orange)
   end
   local x=left+4;local bw=w-x-1
   box(x,6,bw,math.min(h-12,29),'CIPHER MATRIX',C.orange)
   for j=1,math.min(23,h-15) do
    local t=''
    for k=1,math.max(1,bw-4) do
     local v=(j*31+k*17+tick*7)%16
     t=t..('0123456789ABCDEF'):sub(v+1,v+1)
    end
    line(x+2,7+j,t,j%4==0 and C.red or C.gray)
   end
  else
   for i,v in ipairs(vals) do
    line(2,6+i*3,v[1],C.orange)
    line(2,7+i*3,string.format('  %03d DETECTED',v[2]),C.white)
   end
   line(2,22,'SIGNAL MATRIX',C.red)
   for j=1,math.min(6,h-25) do
    local t=''
    for k=1,w-3 do
     local v=(j*13+k*7+tick)%16
     t=t..('0123456789ABCDEF'):sub(v+1,v+1)
    end
    line(2,22+j,t,C.gray)
   end
  end
 else
  line(2,4,'SYSTEM DIAGNOSTICS // HARDWARE NODE',C.lime)
  local free=fs.getFreeSpace('/')
  local total=fs.getCapacity and fs.getCapacity('/') or nil
  local up=math.floor(os.clock())
  local vals={{'NODE ID',os.getComputerID()},{'UPTIME',up..' SEC'},{'FREE STORAGE',tostring(free)},{'CAPACITY',tostring(total or 'N/A')},{'DEFCON',def},{'DISPLAY MODE','SYSTEM'}}
  if wide then
   box(2,6,w-3,math.min(h-12,23),'SYSTEM HEALTH / READ ONLY',C.lime)
   for i,v in ipairs(vals) do
    line(5,8+i*3,string.format('%-19s %s',v[1],tostring(v[2])),i%2==0 and C.white or C.lime)
   end
   local yy=math.min(h-8,33)
   if yy>30 then
    line(3,yy,'PROCESSOR ACTIVITY // VISUAL',C.lime)
    for i=1,math.min(8,h-yy-2) do
     meter(3,yy+i,w-7,(tick*13+i*19)%100,100,C.lime)
    end
   end
  else
   for i,v in ipairs(vals) do
    line(2,6+i*3,v[1],C.lime)
    line(2,7+i*3,tostring(v[2]),C.white)
   end
   line(2,27,'SYSTEM ONLINE',C.lime)
  end
 end
 rule(h-2,mode=='RESEARCH' and C.cyan or mode=='SYSTEM' and C.lime or mode=='INTELLIGENCE' and C.orange or C.red)
 line(2,h-1,'EXTERNAL / READ ONLY',C.gray)
 line(2,h,'OBLIVIO OS 6.0 // '..string.format('%02d:%02d',math.floor(os.clock()/60)%60,math.floor(os.clock())%60),C.gray)
 return true
end
local function cinematicMonitorBoot()
 local w,h=mon.getSize()
 for i=1,4 do
  mon.setBackgroundColor(colors.black);mon.clear()
  mon.setTextColor(i%2==0 and colors.white or colors.red)
  local msg=({'OBLIVIO OS','INITIALIZING NODE','MILITARY DATA LINK','SYSTEM ONLINE'})[i]
  mon.setCursorPos(math.max(1,math.floor((w-#msg)/2)+1),math.max(1,math.floor(h/2)))
  mon.write(msg:sub(1,w))
  sleep(0.18)
 end
end
cinematicMonitorBoot()
-- DEFCON 5 / OBLIVIO BLACK SEAL PROTOCOL (DISPLAY ONLY)
-- Fictional terminal presentation; no filesystem, network or redstone effects.
local sealStart=nil
-- WICKED RISES: fictional glitch animation, monitor-only, no redstone or file operations.
local wickedStart=nil
local wickedScaled=false
local function wickedRises()
 if Alert.get()~=6 then
  wickedStart=nil
  if wickedScaled then pcall(function() mon.setTextScale(0.5) end);wickedScaled=false end
  return false
 end
 if not wickedStart then wickedStart=os.epoch('utc') end
 if not wickedScaled then pcall(function() mon.setTextScale(1) end);wickedScaled=true end
 local elapsed=(os.epoch('utc')-wickedStart)/1000
 local w,h=mon.getSize()
 local phase=math.floor(elapsed)%24
 local tick=math.floor(os.clock()*4)
 mon.setBackgroundColor(colors.black);mon.setTextColor(colors.red);mon.clear()
 local function centerText(y,s,fg,bg)
  if y<1 or y>h then return end
  s=tostring(s)
  mon.setTextColor(fg or colors.red)
  mon.setBackgroundColor(bg or colors.black)
  mon.setCursorPos(math.max(1,math.floor((w-#s)/2)+1),y)
  mon.write(s:sub(1,w))
 end
 local function moving(y,s)
  if y<1 or y>h then return end
  local x=math.max(1,1+(tick*3+y*7)%math.max(1,w-#s+1))
  mon.setCursorPos(x,y);mon.write(s:sub(1,w))
 end
 if phase<6 then
  centerText(1,'!!! SYSTEM ERROR // SIGNAL LOST !!!',colors.white,colors.red)
  centerText(math.floor(h/2)-2,'ERROR 0xW1CKED',colors.red)
  centerText(math.floor(h/2),'CORRUPTED VIDEO FEED',colors.white)
  centerText(math.floor(h/2)+2,tick%2==0 and 'RECONNECTING...' or 'ACCESS OVERRIDDEN',colors.red)
 elseif phase<15 then
  centerText(1,'W I C K E D   R I S E S',colors.white,colors.red)
  for y=3,math.max(3,h-3),math.max(3,math.floor(h/5)) do
   moving(y,(tick+y)%2==0 and 'HA HA HAHA' or 'HAHA HA HA')
  end
  if w>=36 and h>=18 then
   local letters={
    H={'#   #','#   #','#####','#   #','#   #'},
    A={' ### ','#   #','#####','#   #','#   #'},
    [' ']={'   ','   ','   ','   ','   '}
   }
   local phrase='HA HA'
   local width=30
   local start=1+(tick*2)%math.max(1,w-width)
   local top=math.max(3,math.floor(h/2)-8)
   for row=1,5 do
    local parts={}
    for i=1,#phrase do
     local ch=phrase:sub(i,i)
     parts[#parts+1]=letters[ch][row]
    end
    local line=table.concat(parts,' ')
    mon.setCursorPos(start,top+row-1)
    mon.setTextColor(colors.red)
    mon.write(line:sub(1,math.max(0,w-start+1)))
   end
  end
  local cy=math.floor(h/2)
  centerText(cy-1,'   .------.   ',colors.white)
  centerText(cy,'  |  o  o  |  ',colors.red)
  centerText(cy+1,'  |  \\__/  |  ',colors.red)
  centerText(cy+2,'   `------`   ',colors.white)
 else
  centerText(1,'OBLIVIO // WICKED RISES',colors.white,colors.red)
  local y=math.floor(h/2)
  if w>=24 then
   centerText(y,'DO YOU WANNA PLAY A GAME?',colors.red)
  else
   centerText(y-1,'DO YOU WANNA',colors.red)
   centerText(y+1,'PLAY A GAME?',colors.red)
  end
  centerText(h-2,'HA HA HAHA',colors.darkGray)
 end
 return true
end

local function simulatedLockdown()
 if Alert.get()~=5 then sealStart=nil;return false end
 if not sealStart then sealStart=os.epoch('utc') end
 local elapsed=math.max(0,math.floor((os.epoch('utc')-sealStart)/1000))
 local left=math.max(0,300-elapsed)
 local w,h=mon.getSize()
 local tick=math.floor(os.clock()*2)
 local function band(y,bg)
  if y<1 or y>h then return end
  mon.setBackgroundColor(bg);mon.setCursorPos(1,y);mon.write((' '):rep(w))
 end
 local function msg(y,s,fg,bg)
  if y<1 or y>h then return end
  s=tostring(s)
  mon.setBackgroundColor(bg or colors.black);mon.setTextColor(fg or colors.white)
  mon.setCursorPos(math.max(1,math.floor((w-#s)/2)+1),y)
  mon.write(s:sub(1,w))
 end
 local function bar(y,pct,width)
  width=math.min(width,w-4);if width<4 then return end
  local count=math.floor(width*math.max(0,math.min(1,pct)))
  msg(y,'['..string.rep('=',count)..string.rep('-',width-count)..']',colors.red)
 end
 mon.setBackgroundColor(colors.black);mon.clear()
 band(1,colors.red)
 msg(1,'OBLIVIO // BLACK SEAL',colors.white,colors.red)
 local flash=tick%2==0
 if w>=45 then
  local center=math.floor(h/2)
  msg(3,'SECURITY DIRECTIVE 001',colors.lightGray)
  msg(5,'DEFCON 5 // TOTAL CONTAINMENT',colors.red)
  band(7,colors.gray)
  msg(7,'RESTRICTED SYSTEM ACCESS',colors.white,colors.gray)
  msg(center-8,flash and 'ACCESS DENIED' or 'AUTHORIZATION REVOKED',colors.red)
  msg(center-5,'CENTRAL COMMAND HAS INITIATED BLACK SEAL',colors.white)
  msg(center-3,'ARCHIVE SANITIZATION SEQUENCE',colors.orange)
  msg(center-1,'T - '..string.format('%02d:%02d',math.floor(left/60),left%60),colors.red)
  bar(center+1,elapsed/300,math.min(46,w-8))
  local phases={'SEALING ACCESS CHANNELS','REVOKING ACTIVE CREDENTIALS','ISOLATING ARCHIVE INDEX','PURGING ENCRYPTION KEYS','FINAL CONTAINMENT STAGE'}
  local idx=math.min(5,math.floor(elapsed/60)+1)
  msg(center+4,elapsed>=300 and 'BLACK SEAL COMPLETE' or phases[idx],colors.white)
  msg(center+6,elapsed>=300 and 'ALL EXTERNAL ACCESS TERMINATED' or 'PROTOCOL EXECUTION IN PROGRESS',colors.lightGray)
  msg(h-5,'AUTHORITY: CENTRAL COMMAND // LEVEL 5',colors.red)
  msg(h-3,'RESTORATION REQUIRES DEFCON 1',colors.lightGray)
  band(h,colors.red);msg(h,'OBLIVIO // EMERGENCY SECURITY CHANNEL',colors.white,colors.red)
 else
  msg(3,'DEFCON 5',colors.red)
  msg(5,'BLACK SEAL',colors.white)
  msg(7,flash and 'ACCESS DENIED' or 'LOCKDOWN ACTIVE',colors.red)
  msg(10,'ARCHIVE SEAL',colors.orange)
  msg(12,'T-'..string.format('%02d:%02d',math.floor(left/60),left%60),colors.red)
  bar(14,elapsed/300,math.min(12,w-4))
  local labels={'SEAL CHANNEL','REVOKE ACCESS','ISOLATE INDEX','KEY SANITIZE','FINAL STAGE'}
  msg(17,elapsed>=300 and 'SEAL COMPLETE' or labels[math.min(5,math.floor(elapsed/60)+1)],colors.white)
  msg(h-5,'CENTRAL AUTH',colors.lightGray)
  msg(h-4,'LEVEL 5 ONLY',colors.red)
  msg(h-2,'RESET: DEFCON 1',colors.white)
  band(h,colors.red);msg(h,'OBLIVIO OS',colors.white,colors.red)
 end
 return true
end


-- DEFCON 2-4 / EXTERNAL MONITOR DIRECTIVES
-- Informational visualization; permissions remain enforced by lib/alert.lua.
local function defconDirective()
 local level=Alert.get()
 if level<2 or level>4 then return false end
 local w,h=mon.getSize()
 local profiles={
  [2]={name='ELEVATED',code='INFRASTRUCTURE RESTRICTED',
       note='ADMINISTRATION CLEARANCE REQUIRED',tone=colors.orange,
       steps={'SECURITY POSTURE ELEVATED','CONTROL CHANNELS MONITORED','NON-ADMIN CONTROLS SEALED'}},
  [3]={name='HIGH',code='RESEARCH READ-ONLY',
       note='ARCHIVE MODIFICATION SUSPENDED',tone=colors.yellow,
       steps={'RESEARCH CHANNELS SEALED','RECORDS / READ ONLY','CREATE AND DELETE DISABLED'}},
  [4]={name='SEVERE',code='EMERGENCY ISOLATION',
       note='ESSENTIAL SECURITY FUNCTIONS ONLY',tone=colors.red,
       steps={'NON-ESSENTIAL MODULES DISABLED','SECURITY / STATUS / LOGS ONLINE','CENTRAL AUTHORIZATION REQUIRED'}}
 }
 local p=profiles[level]
 local pulse=math.floor(os.clock()*2)%2==0
 local function line(y,text,fg,bg)
  if y<1 or y>h then return end
  text=tostring(text)
  mon.setBackgroundColor(bg or colors.black)
  mon.setTextColor(fg or colors.white)
  mon.setCursorPos(math.max(1,math.floor((w-#text)/2)+1),y)
  mon.write(text:sub(1,w))
 end
 local function band(y,bg)
  if y<1 or y>h then return end
  mon.setBackgroundColor(bg)
  mon.setCursorPos(1,y)
  mon.write(string.rep(' ',w))
 end
 mon.setBackgroundColor(colors.black);mon.clear()
 band(1,colors.red)
 line(1,'OBLIVIO // SECURITY DIRECTIVE',colors.white,colors.red)
 line(3,'DEFCON '..level..' / '..p.name,p.tone)
 local mid=math.floor(h/2)
 if w>=32 and h>=14 then
  line(5,p.code,pulse and colors.white or p.tone)
  band(7,colors.gray)
  line(7,'ACCESS CONTROL ACTIVE',colors.white,colors.gray)
  for i,t in ipairs(p.steps) do line(mid-2+i*2,t,i==1 and p.tone or colors.lightGray) end
  line(h-4,p.note,p.tone)
  line(h-2,'CENTRAL COMMAND // DEFCON '..level,colors.lightGray)
 else
  line(math.max(5,mid-1),p.code,p.tone)
  line(math.min(h-3,mid+1),p.steps[(math.floor(os.clock()/3)%#p.steps)+1],colors.lightGray)
 end
 band(h,colors.red)
 line(h,'OBLIVIO // RESTRICTED NETWORK',colors.white,colors.red)
 return true
end

local LOGIN_DISPLAY_FLAG='data/system/display_authenticated.flag'
local displayBlank=false
local function displayAllowed()
 if Alert.get()==6 then return true end
 return fs.exists(LOGIN_DISPLAY_FLAG)
end
local function secureBlank()
 if not displayBlank then
  mon.setBackgroundColor(C.black)
  mon.clear()
  displayBlank=true
 end
end
while true do
 if not displayAllowed() then
  secureBlank()
  sleep(0.2)
 else
  displayBlank=false
  local ok,err=pcall(function() if not wickedRises() and not simulatedLockdown() and not defconDirective() then local hostile=Tactical.read();local dossier=PersonnelDisplay.read();if hostile then Tactical.korps(mon,hostile) elseif dossier then PersonnelDisplay.draw(mon,dossier) elseif not alternateView(Modes.get()) then draw(); end end end)
 if not ok then
  mon.setBackgroundColor(C.black);mon.setTextColor(C.red);mon.clear()
  mon.setCursorPos(1,1);mon.write('SECONDARY ERROR')
  mon.setCursorPos(1,2);mon.write(tostring(err):sub(1,18))
 end
 sleep(0.25)
 end
end
]====]
files['startup.lua']=[====[-- OBLIVIO OS 6.2 STABLE / animated boot + auto-discovered displays + Pocket client
if pocket then shell.run('pocket.lua');return end
local cfg=dofile('config.lua')
-- Startup executes on actual computer boot; mark the reboot for central.lua.
if fs.exists('data/system/wicked_login_reboot.flag') then
 local f=fs.open('data/system/wicked_reboot_complete.flag','w')
 if f then f.write('BOOT');f.close() end
end
local Displays=dofile('lib/displays.lua')
local native=term.native()
term.redirect(native)
local primary=Displays.get('primary')
local secondary=Displays.get('secondary')
local function splash(m)
 if not m then return end
 pcall(function()
  m.setTextScale(0.5)
  local w,h=m.getSize()
  m.setBackgroundColor(colors.black);m.setTextColor(colors.red);m.clear()
  local word='OBLIVIO'
  m.setCursorPos(math.max(1,math.floor((w-#word)/2)+1),math.max(1,math.floor(h/2)))
  m.write(word)
 end)
end
splash(primary);splash(secondary)
term.setBackgroundColor(colors.black);term.setTextColor(colors.red);term.clear()
term.setCursorPos(1,1);print('OBLIVIO 6.2 // COMMAND TERMINAL')
term.setTextColor(colors.gray);print(string.rep('-',(term.getSize())))
local steps={
 {'CONFIG',function() return fs.exists('config.lua') end},
 {'DATA STORE',function() dofile('lib/data.lua').init();return true end},
 {'CLASSIFIED VAULT',function() return dofile('lib/secure.lua').configured() end},
 {'NETWORK MODEM',function()
   for _,n in ipairs(peripheral.getNames()) do if peripheral.getType(n)=='modem' then return true end end
   return false
  end},
 {'DISPLAYS',function() return primary~=nil end},
 {'ALERT SYSTEM',function() return type(dofile('lib/alert.lua').get())=='number' end}
}
for _,s in ipairs(steps) do
 term.setTextColor(colors.lightGray);write(s[1]..' ')
 local w=term.getSize()
 local x=select(1,term.getCursorPos())
 write(string.rep('.',math.max(1,w-8-x)))
 local ok,res=pcall(s[2])
 sleep(0.2)
 if ok and res then term.setTextColor(colors.lime);print(' [OK]')
 else term.setTextColor(colors.yellow);print(' [WARN]') end
end
term.setTextColor(colors.red);print('');print('SYSTEM ONLINE')
sleep(1)
term.setBackgroundColor(colors.black);term.setTextColor(colors.red);term.clear()
term.setCursorPos(1,1);print('OBLIVIO 6.2 // COMMAND TERMINAL')
if cfg.role=='central' then
 local jobs={function() term.redirect(native);shell.run('central.lua') end}
 if primary then jobs[#jobs+1]=function() shell.run('dashboard.lua') end end
 if secondary then jobs[#jobs+1]=function() shell.run('secondary.lua') end end
 parallel.waitForAll(table.unpack(jobs))
elseif cfg.role=='terminal' then shell.run('terminal.lua')
else print('Invalid role: '..tostring(cfg.role)) end
term.redirect(native)
]====]
files['terminal.lua']=[====[-- OBLIVIO OS 6.2 / COMMAND TERMINAL REWORK
-- Compatible with central protocol oblivio_v2. No remote filesystem modifications.
local Net=dofile('lib/net.lua')
local Secure=dofile('lib/secure.lua')
local cfg=dofile('config.lua')
local Log=dofile('lib/log.lua')
local centralID=nil
local authorized=false
local lastAlert='NONE'
local connectedAt=os.clock()
local history={}
local selected=1
local bootAt=os.clock()
local function line(y,text,color,bg)
 local w,h=term.getSize()
 if y<1 or y>h then return end
 term.setCursorPos(1,y)
 term.setBackgroundColor(bg or colors.black)
 term.setTextColor(color or colors.white)
 term.write(tostring(text):sub(1,w)..string.rep(' ',math.max(0,w-#tostring(text))))
end
local function frame(title,subtitle)
 local w,h=term.getSize()
 term.setBackgroundColor(colors.black);term.clear()
 line(1,' O B L I V I O  O S  //  COMMAND TERMINAL 6.2',colors.white,colors.red)
 line(2,' '..(title or 'CENTRAL UPLINK')..'  |  NODE '..os.getComputerID(),colors.red)
 line(3,' '..(subtitle or 'SECURE NETWORK INTERFACE'),colors.lightGray)
 line(h,' [UP/DOWN] SELECT  [ENTER] OPEN  [Q] BACK',colors.lightGray)
end
local function center(y,text,color)
 local w=term.getSize()
 term.setCursorPos(math.max(1,math.floor((w-#text)/2)+1),y)
 term.setTextColor(color or colors.white)
 term.write(text:sub(1,w))
end
local function pause()
 local _,h=term.getSize()
 line(h,' PRESS ENTER / SPACE TO RETURN',colors.gray)
 while true do
  local e,k=os.pullEvent()
  if e=='key' and (k==keys.enter or k==keys.numPadEnter or k==keys.space or k==keys.escape) then return end
 end
end
local function logEvent(s)
 history[#history+1]=os.date('%H:%M:%S')..' '..tostring(s)
 if #history>50 then table.remove(history,1) end
end
local function request(msg,timeout)
 if not centralID then return nil end
 Net.send(centralID,msg)
 local deadline=os.clock()+(timeout or 5)
 while os.clock()<deadline do
  local id,response=Net.receive(math.max(.1,deadline-os.clock()))
  if id==centralID and type(response)=='table' then
   if response.action=='ALERT' then
    lastAlert=tostring(response.text or 'ALERT')
    logEvent('ALERT '..lastAlert)
   else return response end
  end
 end
 return nil
end
local function discover()
 frame('NETWORK DISCOVERY','SEARCHING CENTRAL COMMAND')
 Net.broadcast({action='HELLO'})
 local deadline=os.clock()+6
 local spin={'|','/','-','\\'}
 local step=1
 while os.clock()<deadline do
  local w,h=term.getSize()
  line(math.max(5,math.floor(h/2)),' SCANNING REDNET '..spin[step]..'  CENTRAL NODE 40',colors.yellow)
  step=step%4+1
  local id,msg=Net.receive(.25)
  if id and type(msg)=='table' and msg.action=='WELCOME' and id==40 then
   centralID=id;logEvent('UPLINK ESTABLISHED / 40');return true
  end
 end
 frame('NETWORK OFFLINE','CENTRAL ID 40 NOT FOUND')
 line(6,' Verify wireless modems and central server.',colors.red)
 pause();return false
end
local function login()
 frame('IDENTITY VERIFICATION','CHALLENGE-RESPONSE AUTHENTICATION')
 local r=request({action='AUTH_CHALLENGE'},5)
 if not r or r.action~='AUTH_CHALLENGE_RESULT' or not r.nonce then
  line(7,' AUTH CHALLENGE UNAVAILABLE',colors.red);pause();return false
 end
 line(6,' CENTRAL AUTHORITY: 40',colors.lightGray)
 line(8,' ADMIN PIN:',colors.yellow)
 term.setCursorPos(3,10);term.setTextColor(colors.white)
 local pin=read('*')
 local proof=Secure.sha256(tostring(pin)..':'..r.nonce)
 pin=nil
 local answer=request({action='AUTH',proof=proof},5)
 if answer and answer.action=='AUTH_RESULT' and answer.ok then
  authorized=true;logEvent('AUTHENTICATED')
  pcall(Log.write,'AUTH','Terminal 6.2 authenticated')
  return true
 end
 frame('ACCESS DENIED','INVALID AUTHORIZATION')
 line(7,answer and answer.locked and ' TERMINAL LOCKED / RETRY LATER' or ' INVALID CREDENTIALS',colors.red)
 pause();return false
end
local function dashboard()
 local r=request({action='STATUS'})
 frame('COMMAND OVERVIEW','LIVE CENTRAL STATUS')
 if not r then line(7,' CENTRAL NOT RESPONDING',colors.red);pause();return end
 local values={
  {'CENTRAL CORE',r.core},{'DEFCON LEVEL',r.defcon},
  {'ACTIVE PROJECTS',r.projects},{'EXPERIMENTS',r.experiments},
  {'PERIPHERALS',r.peripherals},{'RADIO ALERT',lastAlert}
 }
 for i,v in ipairs(values) do
  line(5+i*2,string.format(' %-18s : %s',v[1],tostring(v[2] or 'UNKNOWN')),i==2 and colors.red or colors.white)
 end
 pause()
end
local function controls()
 local names={}
 for n in pairs(cfg.outputs or {}) do names[#names+1]=n end
 table.sort(names)
 if #names==0 then
  frame('INFRASTRUCTURE','NO CONFIGURED OUTPUTS')
  line(7,' Configure outputs in config.lua on the central.',colors.yellow)
  pause();return
 end
 local idx=1
 while true do
  frame('INFRASTRUCTURE CONTROL','REMOTE REDSTONE / CONFIRM EACH ACTION')
  local _,h=term.getSize()
  local visible=math.max(1,h-8)
  local offset=math.max(0,math.min(idx-math.floor(visible/2),#names-visible))
  for j=1,math.min(visible,#names-offset) do
   local k=j+offset
   line(4+j,(k==idx and ' > ' or '   ')..names[k],k==idx and colors.yellow or colors.lightGray)
  end
  local e,k=os.pullEvent()
  if e=='key' then
   if k==keys.up then idx=math.max(1,idx-1)
   elseif k==keys.down then idx=math.min(#names,idx+1)
   elseif k==keys.escape then return
   elseif k==keys.enter or k==keys.numPadEnter then
    frame('ACTION CONFIRMATION','REMOTE INFRASTRUCTURE')
    line(7,' TARGET: '..names[idx],colors.yellow)
    line(9,' Press Y to send command, N to cancel.',colors.red)
    local _,choice=os.pullEvent('char')
    if choice:lower()=='y' then
     local r=request({action='CONTROL',name=names[idx]})
     frame('COMMAND RESULT','CENTRAL RESPONSE')
     line(7,r and tostring(r.message or r.action) or 'NO RESPONSE',r and colors.lime or colors.red)
     logEvent('CONTROL '..names[idx])
     pause()
    end
   end
  elseif e=='char' and k:lower()=='q' then return end
 end
end
local function radio()
 frame('RADIO TRAFFIC','LAST CENTRAL SECURITY ALERT')
 line(6,' '..lastAlert,colors.red)
 line(9,' Messages are received during central requests.',colors.gray)
 pause()
end
local function diagnostic()
 frame('TERMINAL DIAGNOSTICS','LOCAL SYSTEM TELEMETRY')
 local modems=0
 for _,n in ipairs(peripheral.getNames()) do if peripheral.hasType(n,'modem') then modems=modems+1 end end
 local entries={
  'NODE ID: '..os.getComputerID(),
  'CENTRAL ID: '..tostring(centralID or 'OFFLINE'),
  'MODEMS: '..modems,
  'FREE STORAGE: '..tostring(fs.getFreeSpace('/'))..' B',
  'UPTIME: '..math.floor(os.clock())..' SEC',
  'AUTHENTICATED: '..tostring(authorized),
  'LINK PROTOCOL: '..Net.protocol()
 }
 for i,v in ipairs(entries) do line(4+i*2,' '..v,colors.lightGray) end
 pause()
end
local function activity()
 frame('SESSION ACTIVITY','LOCAL TERMINAL AUDIT')
 local _,h=term.getSize()
 local first=math.max(1,#history-(h-7))
 for i=first,#history do line(4+i-first+1,' '..history[i],colors.lightGray) end
 pause()
end
local function boot()
 term.setBackgroundColor(colors.black);term.clear()
 local w,h=term.getSize()
 local stages={'INITIALIZING COMMAND TERMINAL','LOADING SECURE CHANNEL',
  'ESTABLISHING REDNET UPLINK','VERIFYING CENTRAL AUTHORITY','READY'}
 for i,s in ipairs(stages) do
  frame('SYSTEM INITIALIZATION','COMMAND TERMINAL / VERSION 6.2')
  center(math.floor(h/2)-1,s,i==#stages and colors.lime or colors.red)
  center(math.floor(h/2)+1,'['..string.rep('#',i*6)..string.rep('-',30-i*6)..']',colors.red)
  sleep(.22)
 end
end
local function main()
 local opened=Net.openAll()
 boot()
 if #opened==0 then frame('NO MODEM','NETWORK UNAVAILABLE');pause();return end
 if not discover() or not login() then return end
 local options={
  {'CENTRAL OVERVIEW',dashboard},
  {'INFRASTRUCTURE CONTROL',controls},
  {'SECURITY RADIO',radio},
  {'TERMINAL DIAGNOSTICS',diagnostic},
  {'SESSION ACTIVITY',activity},
  {'RECONNECT CENTRAL',function() discover() end},
  {'DISCONNECT',function() return 'exit' end}
 }
 while true do
  frame('COMMAND MENU','SECURE UPLINK '..tostring(centralID or 'OFFLINE'))
  local _,h=term.getSize()
  local visible=math.max(1,h-8)
  local offset=math.max(0,math.min(selected-math.floor(visible/2),#options-visible))
  for i=1,math.min(visible,#options-offset) do
   local j=i+offset
   line(4+i,(j==selected and ' > ' or '   ')..options[j][1],
    j==selected and colors.yellow or colors.lightGray)
  end
  local e,k=os.pullEvent()
  if e=='key' then
   if k==keys.up then selected=math.max(1,selected-1)
   elseif k==keys.down then selected=math.min(#options,selected+1)
   elseif k==keys.escape then break
   elseif k==keys.enter or k==keys.numPadEnter then
    local result=options[selected][2]()
    if result=='exit' then break end
   end
  elseif e=='char' then
   if k:lower()=='q' then break end
   local n=tonumber(k)
   if n and n>=1 and n<=#options then selected=n end
  end
 end
 logEvent('SESSION CLOSED')
 pcall(Log.write,'NETWORK','Terminal 6.2 disconnected')
 frame('SESSION TERMINATED','SECURE LINK CLOSED')
end
local ok,err=pcall(main)
if not ok then
 term.setBackgroundColor(colors.black);term.clear()
 print('OBLIVIO TERMINAL 6.2 / ERROR')
 print(tostring(err))
end
]====]

-- Full package integrity: validate source syntax before touching installed modules.
local count=0
for path,source in pairs(files) do
 count=count+1
 local fn,err=load(source,'@'..path,'t',_ENV)
 if not fn then
  print('PACKAGE SYNTAX ERROR: '..path)
  print(tostring(err))
  print('NO FILES CHANGED')
  return
 end
end
if count~=31 then print('PACKAGE INCOMPLETE: '..count..'/31');return end
local cfgPath='config.lua'
if not fs.exists(cfgPath) then
 print('config.lua missing; no files changed.');return
end
local ok,cfg=pcall(dofile,cfgPath)
if not ok or type(cfg)~='table' then
 print('Invalid config.lua; no files changed.');return
end
local role=tostring(cfg.role or ''):lower()
local isPocket=role=='pocket' or (pocket and pocket.isPocket and pocket.isPocket())
local selected={}
if isPocket then
 for _,p in ipairs({'pocket.lua','lib/ui.lua','lib/net.lua','lib/log.lua','lib/data.lua','lib/access.lua','lib/alert.lua','lib/links.lua','lib/report.lua','lib/theme.lua','lib/secure.lua'}) do
  if files[p] then selected[#selected+1]=p end
 end
else
 for p in pairs(files) do selected[#selected+1]=p end
end
table.sort(selected)
-- R4 boot hook is prepended to the user's existing startup, preserving its content.
-- It runs before central, dashboard and secondary are launched on a genuine reboot.
local BOOT_TAG='-- OBLIVIO BOOT SECURITY R6'
local BOOT_HOOK=[===[-- OBLIVIO BOOT SECURITY R6
if not pocket then
 local auth='data/system/display_authenticated.flag'
 if fs.exists(auth) then fs.delete(auth) end
 local marker='data/system/wicked_login_reboot.flag'
 if fs.exists(marker) then
  local ok,err=pcall(function()
   local Alert=dofile('lib/alert.lua')
   if Alert.get()==6 then
    assert(Alert.change(1,'REBOOT / AUTH LOCK CLEARED'),'DEFCON reset failed')
   end
   fs.delete(marker)
   if fs.exists('data/system/wicked_reboot_complete.flag') then
    fs.delete('data/system/wicked_reboot_complete.flag')
   end
  end)
  if not ok then print('WICKED REBOOT RESET FAILED: '..tostring(err)) end
 end
end
]===]
local startupSource=nil
local startupOriginal=nil
local startupPath='startup.lua'
local isCentral=(role=='central')
if isCentral then
 local h=fs.open(startupPath,'r')
 if not h then print('STARTUP MISSING; no files changed');return end
 startupSource=h.readAll();h.close()
 startupOriginal=startupSource
 if not startupSource:find(BOOT_TAG,1,true) then
  -- R4/R5 prepended hook ends at the first top-level `end` line.
  -- Its internal blocks are indented, so this anchor is unambiguous.
  local oldR4=startupSource:find('-- OBLIVIO WICKED REBOOT FIX R4',1,true)==1
  local oldR5=startupSource:find('-- OBLIVIO WICKED REBOOT FIX R5',1,true)==1
  local oldR6=startupSource:find('-- OBLIVIO BOOT SECURITY R6',1,true)==1
  if oldR4 or oldR5 or oldR6 then
   local hookEnd=startupSource:find('\nend\n',1,true)
   if not hookEnd then
    print('BOOT HOOK END NOT FOUND; INSTALL CANCELLED')
    return
   end
   startupSource=startupSource:sub(hookEnd+5)
  end
  -- Remove the pre-login OBLIVIO splash on external monitors.
  -- The login terminal keeps its normal boot animation.
  startupSource=startupSource:gsub('splash%(primary%);splash%(secondary%)','-- External monitors stay black until authentication')
  files[startupPath]=BOOT_HOOK..'\n'..startupSource
 end
end
local changed,staging={},0
for _,p in ipairs(selected) do
 if p~='startup.lua' or isCentral or not fs.exists(p) then
  local h=fs.exists(p) and fs.open(p,'r') or nil
  local previous=h and h.readAll() or nil
  if h then h.close() end
  if previous~=files[p] then
   changed[#changed+1]=p
   staging=staging+#files[p]
  end
 end
end
print('OBLIVIO OS 7.2.1 FULL / AUDIO RANGE')
print('PACKAGE: '..count..' / SELECTED: '..#selected..' / CHANGED: '..#changed)
print('FREE: '..tostring(fs.getFreeSpace('/'))..' B')
print('STAGING: '..staging..' B')
if #changed==0 then
 print('Already up to date. Syntax checks passed.')
 return
end
local free=fs.getFreeSpace('/')
if type(free)=='number' and free<staging+8192 then
 print('INSUFFICIENT SPACE. No files changed.')
 return
end
print('PRESERVED: data/, config.lua, backups, security vault')
print('WICKED: CENTRAL / VAULT / POCKET (3 FAILURES)')
print('STARTUP: existing boot preserved; R6 authentication gate applied')
write('Type INSTALL to continue: ')
if read()~='INSTALL' then print('Cancelled');return end
local staged={}
local function cleanStage()
 for _,t in ipairs(staged) do if fs.exists(t.tmp) then fs.delete(t.tmp) end end
end
for _,p in ipairs(changed) do
 local dir=fs.getDir(p)
 if dir~='' and not fs.exists(dir) then fs.makeDir(dir) end
 local tmp=p..'.64r9stage'
 if fs.exists(tmp) then print('Stage file already exists: '..tmp);cleanStage();return end
 local h=fs.open(tmp,'w')
 if not h then print('Cannot stage: '..p);cleanStage();return end
 local wrote,err=pcall(function() h.write(files[p]) end)
 h.close()
 if not wrote then print('Stage failed: '..p..' '..tostring(err));cleanStage();return end
 local v=fs.open(tmp,'r')
 local actual=v and v.readAll() or nil
 if v then v.close() end
 if actual~=files[p] or not load(actual,'@'..tmp,'t',_ENV) then
  print('Stage verification failed: '..p);cleanStage();fs.delete(tmp);return
 end
 staged[#staged+1]={path=p,tmp=tmp}
end
-- Preserve the original startup before applying the R4 reboot hook.
if isCentral and startupSource and files[startupPath]~=startupSource then
 local backup='startup_pre_defcon_r9.lua'
 local suffix=1
 while fs.exists(backup) do
  backup='startup_pre_defcon_r9_'..suffix..'.lua'
  suffix=suffix+1
  if suffix>100 then
   print('TOO MANY STARTUP BACKUPS; INSTALL CANCELLED')
   cleanStage();return
  end
 end
 local h=fs.open(backup,'w')
 if not h then print('CANNOT BACK UP STARTUP');cleanStage();return end
 h.write(startupOriginal);h.close()
 local v=fs.open(backup,'r');local check=v and v.readAll() or nil
 if v then v.close() end
 if check~=startupOriginal then print('STARTUP BACKUP VERIFICATION FAILED');cleanStage();return end
 print('STARTUP BACKUP: '..backup)
end
-- Only commit after all staged modules pass syntax and exact-byte verification.
for _,t in ipairs(staged) do
 if fs.exists(t.path) then fs.delete(t.path) end
 fs.move(t.tmp,t.path)
 print('INSTALLED: '..t.path)
end
print('INSTALL COMPLETE. Run reboot.')
print('No user records modified. Existing startup backed up before R4 boot-hook change.')
]========]
files['oblivio_array/oblivio8/echo.lua']=[========[
-- ECHO NEMESIS // FULL 8.5 // CC:Tweaked
-- Um unico arquivo. Execute como installer.lua uma vez; instala startup.lua.
-- Interface ASCII intencional para compatibilidade com CraftOS.
local C=colors
local mon=nil
local speaker=nil
local preferred='monitor_4'
local monitorScale=1
local function locate()
  if peripheral.isPresent(preferred) and peripheral.getType(preferred)=='monitor' then mon=peripheral.wrap(preferred)
  else mon=peripheral.find('monitor') end
  speaker=peripheral.find('speaker')
  if mon then pcall(function() mon.setTextScale(monitorScale) end) end
end
locate()
math.randomseed((os.epoch and os.epoch('utc') or os.time()*1000)%2147483647)
-- Corsa e uma abelha MACHO; todos os registros usam ele/dele.
-- Gore narrativo: sofrimento, sangue e ferimentos sem descricoes anatomicas excessivas.
local captivityDays={
 {name='DIA 01',title='DIA 01 // A PRIMEIRA NOITE',lines={
  'OBLIVIO // REGISTRO 01/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA NOITE',
  '',
  'RELATORIO OBLIVIO:',
  'A porta se fechou e nao houve qualquer explicacao. O isolamento impediu Nemesis de medir o tempo. Em uma caixa proxima, Corsa se agitava, mas ela nao conseguia alcanca-lo. Devoto e Belladonna identificaram imediatamente esse vinculo como uma forma de pressao.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu chamava Hunter porque era a voz que mais queria ouvir. Quando tentei acalmar o Corsa, percebi que minha voz tremia mais que a dele. Eu nao sabia onde estava, nem se alguem sabia que eu tinha desaparecido.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... voce consegue me ouvir? Eu nao consigo ver a porta. Eu so quero tirar o Corsa daqui.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 02',title='DIA 02 // A PRIMEIRA ASA',lines={
  'OBLIVIO // REGISTRO 02/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA ASA',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto feriu uma das asas do Corsa diante de Nemesis. Belladonna registrou sua reacao e repetiu perguntas sobre a KORPS. Nemesis se recusou a responder. OBLIVIO interpretou seu desespero como uma oportunidade, mas nao obteve colaboracao.',
  '',
  'MEMORIA RECUPERADA:',
  'Ele tentou se mover e nao conseguiu. Eu pedia que parassem e repetia que ele nao sabia nada. Eles me olhavam como se cada palavra minha fosse apenas mais uma medida de laboratorio.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu devia ter protegido ele. Eu era responsavel por tanta gente. Por que nao consigo salvar uma abelhinha?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 03',title='DIA 03 // SEM RESPOSTA',lines={
  'OBLIVIO // REGISTRO 03/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM RESPOSTA',
  '',
  'RELATORIO OBLIVIO:',
  'As agressoes ao Corsa continuaram enquanto OBLIVIO procurava dados sobre o Soro Overclock. Belladonna alternou interrogatorios com longos periodos de silencio. Nemesis nao revelou informacoes; os pesquisadores passaram a estudar a possibilidade de extracao neural forcada.',
  '',
  'MEMORIA RECUPERADA:',
  'O Corsa ainda estava vivo. Eu me agarrava a isso. Fiquei tentando lembrar de cada pessoa que poderia encontrar aquela sala, mas os nomes nao abriam a porta.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Kannytsu... se voce estivesse aqui, saberia o que fazer? Eu nao consigo fazer eles pararem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 04',title='DIA 04 // A ESPADA',lines={
  'OBLIVIO // REGISTRO 04/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A ESPADA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO voltou suas perguntas para a Requiem. Devoto manteve o Corsa ferido sob observacao, e Belladonna anotou cada mudanca na voz de Nemesis. Nenhuma resposta deliberada foi obtida.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sabia o que a Requiem significava para a KORPS. Nao podia entregar o que eles queriam. Mas quando olhava para o Corsa, o silencio parecia uma crueldade que eu mesma estava escolhendo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Lirio... eu nao quero que ele sofra por minha causa. Mas eu nao posso contar. Eu nao posso.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 05',title='DIA 05 // O PRECO DO SILENCIO',lines={
  'OBLIVIO // REGISTRO 05/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O PRECO DO SILENCIO',
  '',
  'RELATORIO OBLIVIO:',
  'Durante novas sessoes de coacao, Devoto voltou a mutilar Corsa. Belladonna exigiu dados sobre os Reparos Extras. A recusa de Nemesis foi registrada como persistente, apesar de seu evidente sofrimento emocional.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentei negociar outra coisa. Pedi agua, descanso, qualquer coisa que ajudasse o Corsa. Eles so repetiam perguntas. Descobri que, naquela sala, ate a compaixao tinha sido transformada em instrumento.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... voce me disse uma vez que ninguem ficaria para tras? Eu nao sei mais o que fazer.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 06',title='DIA 06 // O ULTIMO ZUMBIDO',lines={
  'OBLIVIO // REGISTRO 06/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O ULTIMO ZUMBIDO',
  '',
  'RELATORIO OBLIVIO:',
  'O estado do Corsa se agravou. Nemesis permaneceu ao lado dele sem poder prestar ajuda. A OBLIVIO encerrou a sessao sem registrar qualquer colaboracao voluntaria e manteve o animal sob observacao ate o dia seguinte.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu falava baixinho para ele nao ter medo. Disse que, quando saissimos dali, eu o levaria para um lugar cheio de flores. Nao sei se ele me escutava. Eu precisava acreditar que sim.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Corsa... fica comigo. Eu prometo que vou achar uma saida. So mais um dia, por favor.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 07',title='DIA 07 // O DIA EM QUE PAROU',lines={
  'OBLIVIO // REGISTRO 07/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O DIA EM QUE PAROU',
  '',
  'RELATORIO OBLIVIO:',
  'Corsa morreu no setimo dia, em consequencia dos ferimentos acumulados. Devoto e Belladonna registraram o luto de Nemesis. Mesmo nesse momento, nao houve divulgacao voluntaria de informacoes da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Esperei ouvir o zumbido dele. Fiquei em silencio para nao perder o menor som. Quando entendi que nao ouviria mais nada, a sala pareceu maior e mais vazia. Eu continuava chamando o nome dele.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nao me digam para ficar calma. Voces mataram o Corsa. Ele so queria ficar comigo.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 08',title='DIA 08 // A AUSENCIA',lines={
  'OBLIVIO // REGISTRO 08/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A AUSENCIA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO manteve Nemesis isolada e monitorou respostas a sons semelhantes ao zumbido de uma abelha. Os resultados indicaram forte associacao afetiva. Nenhum dado foi entregue por escolha da paciente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ainda olhava para onde a caixa ficava. Por um instante, achei que ele estava ali. Depois lembrei. Nao sei o que e pior: esquecer por um segundo ou lembrar de novo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... voce ouviu isso? Eu sei que nao pode ser ele. Mas eu queria tanto que fosse.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 09',title='DIA 09 // SONO INTERROMPIDO',lines={
  'OBLIVIO // REGISTRO 09/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SONO INTERROMPIDO',
  '',
  'RELATORIO OBLIVIO:',
  'Luzes e sinais sonoros interromperam repetidamente o descanso de Nemesis. Os interrogatorios continuaram, agora combinados com tentativas de leitura de memoria. O consentimento permaneceu negado.',
  '',
  'MEMORIA RECUPERADA:',
  'Toda vez que adormecia, sonhava com o Corsa voando. Acordava com a certeza de que ainda poderia protege-lo, e entao via a mesma parede. Ja nao sabia quando tinha sido a ultima vez que dormi de verdade.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nyrex... me deixa dormir. Eu so quero sonhar com ele mais uma vez.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 10',title='DIA 10 // O VIDRO',lines={
  'OBLIVIO // REGISTRO 10/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O VIDRO',
  '',
  'RELATORIO OBLIVIO:',
  'Nemesis foi colocada diante de uma superficie de observacao. OBLIVIO manteve seus operadores fora de vista e registrou sua resposta ao isolamento. A paciente continuou reconhecendo os nomes de seus companheiros.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu via meu reflexo e tentava lembrar da pessoa que tinha sido antes de tudo isso. Eu ainda era Nemesis. Ainda sabia quem eram meus amigos. Isso era tudo o que eu tinha.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Manntys... se estiver do outro lado, fala comigo. Nem precisa abrir a porta. So responde.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 11',title='DIA 11 // A PROMESSA',lines={
  'OBLIVIO // REGISTRO 11/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PROMESSA',
  '',
  'RELATORIO OBLIVIO:',
  'O interrogatorio explorou a relacao afetiva de Nemesis com Hunter. Nao foi recuperada nenhuma prova de que Hunter soubesse do local do cativeiro. O sentimento de abandono foi registrado como percepcao da paciente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu imaginava os passos dele no corredor. Tentava reconhecer sua voz em cada ruido. Eu tinha tanta certeza de que ele viria que comecei a me sentir culpada por duvidar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu ainda estou aqui. Eu esperei hoje tambem. Voce sabe que eu desapareci?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 12',title='DIA 12 // UMA FIGURA PATERNA',lines={
  'OBLIVIO // REGISTRO 12/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: UMA FIGURA PATERNA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO apresentou referencias a KROWSVEN para avaliar a persistencia de memorias pessoais. Nemesis o reconheceu como figura paterna. O procedimento nao produziu divulgacao voluntaria de dados da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu queria perguntar se ele estava decepcionado comigo. A doenca tinha mudado tanta coisa. Antes eu sabia liderar; agora mal conseguia controlar o medo. Mas ainda queria ouvir que eu nao tinha sido esquecida.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu fui uma boa lider? Se eu fiz algo errado, por favor, me diz.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 13',title='DIA 13 // A PERGUNTA SOBRE ARC',lines={
  'OBLIVIO // REGISTRO 13/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PERGUNTA SOBRE ARC',
  '',
  'RELATORIO OBLIVIO:',
  'Uma lembranca de Arc surgiu durante a leitura neural. Nemesis relacionou a memoria a Hunter e ao fato de ele ter matado Arc. O motivo do ocorrido nao foi recuperado; nenhuma justificativa foi estabelecida pelo arquivo.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tinha uma pergunta que nunca parava de voltar. Mesmo naquela sala, mesmo depois do Corsa, eu precisava entender o que Hunter tinha feito. Nao era uma resposta que os pesquisadores pudessem me dar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... por que voce matou o Arc? O que aconteceu entre voces?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 14',title='DIA 14 // RESPOSTA AUSENTE',lines={
  'OBLIVIO // REGISTRO 14/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: RESPOSTA AUSENTE',
  '',
  'RELATORIO OBLIVIO:',
  'A lembranca sobre Hunter e Arc voltou de forma recorrente. O arquivo contem somente o questionamento de Nemesis, sem registro confiavel da resposta de Hunter ou das circunstancias da morte de Arc.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava imaginar a resposta e odiava perceber que nao sabia. Tinha medo de estar lembrando apenas de partes. Tinha medo de nunca conseguir perguntar olhando nos olhos dele.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter, eu nao quero uma desculpa inventada. Eu quero que voce me diga por que matou o Arc.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 15',title='DIA 15 // TODOS OS NOMES',lines={
  'OBLIVIO // REGISTRO 15/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: TODOS OS NOMES',
  '',
  'RELATORIO OBLIVIO:',
  'OBLIVIO testou a memoria de reconhecimento com nomes dos Combatentes. Nemesis identificou seus antigos companheiros, demonstrando que a doenca nao havia apagado seus vinculos pessoais.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu repetia os nomes como quem conta coisas que nao pode perder: End, Abel, Roxie, Vlad, Athena, Hades. Havia muitos rostos na minha cabeca e nenhum deles estava naquela sala.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: End... Abel... Roxie... eu lembro de voces. Alguem ainda lembra de mim?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 16',title='DIA 16 // CONTAGEM QUEBRADA',lines={
  'OBLIVIO // REGISTRO 16/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: CONTAGEM QUEBRADA',
  '',
  'RELATORIO OBLIVIO:',
  'Sem referencias externas, Nemesis perdeu a capacidade de estimar com seguranca a duracao do cativeiro. Os interrogatorios continuaram sem sucesso voluntario.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu contava os dias nas vezes em que a porta abria. Depois percebi que podiam abrir duas vezes na mesma noite. Eu nao sabia mais se era a decima sexta manha ou apenas outra hora escura.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Roxie... que dia e hoje? Me diz que ainda existe um mundo la fora.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 17',title='DIA 17 // DENTRO DA CABECA',lines={
  'OBLIVIO // REGISTRO 17/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: DENTRO DA CABECA',
  '',
  'RELATORIO OBLIVIO:',
  'OBLIVIO intensificou tentativas de acesso neural sem consentimento. Os dados eventualmente recuperados nao podem ser tratados como declaracoes voluntarias de Nemesis.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sentia minhas lembrancas sendo puxadas para fora de ordem. Via lugares que nao queria mostrar e pessoas que nao queria expor. Minha boca permanecia fechada. Eles procuravam outro caminho.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Saiam da minha cabeca! Eu nao dei permissao. Eu nunca contei nada!',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 18',title='DIA 18 // ABANDONO PERCEBIDO',lines={
  'OBLIVIO // REGISTRO 18/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: ABANDONO PERCEBIDO',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto e Belladonna exploraram a ideia de que os Combatentes teriam abandonado Nemesis. O arquivo nao confirma que Hunter ou os demais soubessem do cativeiro.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu comecei a acreditar que ninguem viria. E me odiei por acreditar nisso. Talvez estivessem me procurando. Talvez nem soubessem. A sala nao deixava entrar respostas, so duvidas.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Vlad... por que ninguem veio? Ou sera que voces nem sabem onde estou?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 19',title='DIA 19 // A AMEACA',lines={
  'OBLIVIO // REGISTRO 19/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A AMEACA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO anunciou uma mudanca de protocolo. A partir do dia seguinte, Devoto e Belladonna passariam a realizar procedimentos fisicos diretamente em Nemesis.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ouvi eles discutindo o que fariam comigo. Fiquei tentando imaginar o rosto de Athena e Hades, como se lembrar de alguem inocente pudesse me manter inteira.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Athena... Hades... fiquem longe daqui. Eu nao quero que encontrem voces tambem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 20',title='DIA 20 // A PRIMEIRA SESSAO',lines={
  'OBLIVIO // REGISTRO 20/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA SESSAO',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto e Belladonna iniciaram agressoes fisicas sistematicas contra Nemesis. A Flor do Wither dificultou a recuperacao. O objetivo declarado continuou sendo a obtencao de dados da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Quando percebi que tinham mudado de metodo, pedi que voltassem a me deixar sozinha. Eu tinha medo do escuro antes. Agora tinha medo de ouvir a porta abrir.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... agora estao me machucando. Eu nao consigo fazer eles pararem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 21',title='DIA 21 // MARCAS QUE FICAM',lines={
  'OBLIVIO // REGISTRO 21/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: MARCAS QUE FICAM',
  '',
  'RELATORIO OBLIVIO:',
  'Ferimentos persistentes foram documentados. A doenca preexistente agravou a deterioracao e tornou a recuperacao instavel. Belladonna registrou sinais de exaustao.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava me levantar e meu corpo nao respondia como antes. A cada tentativa, lembrava de como corria com os Combatentes. Era como assistir a vida de outra pessoa.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu nao consigo ficar em pe. Eu queria que voce me visse antes de tudo isso.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 22',title='DIA 22 // OS DOIS CHIFRES',lines={
  'OBLIVIO // REGISTRO 22/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: OS DOIS CHIFRES',
  '',
  'RELATORIO OBLIVIO:',
  'No dia 22, Devoto serrou os dois chifres da cabeca de Nemesis durante uma sessao de tortura supervisionada por Belladonna. O procedimento causou sofrimento intenso e sangramento. Nenhuma informacao foi entregue voluntariamente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sabia que eles eram parte de mim. Pedi que parassem antes de comecarem. Depois, quando tudo terminou, levei um tempo para entender que nao estavam mais la. Nao era so dor. Era olhar para mim e sentir que tinham apagado outra parte de quem eu era.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Devoto... nao. Belladonna, manda ele parar. Abel... ele tirou os dois. Os meus dois chifres.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 23',title='DIA 23 // A REQUIEM',lines={
  'OBLIVIO // REGISTRO 23/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A REQUIEM',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO voltou a exigir informacoes sobre a Requiem. As agressoes continuaram, mas Nemesis nao colaborou. Leituras neurais foram usadas como alternativa coercitiva.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu mal conseguia organizar as palavras. Eles perguntavam pela espada como se eu fosse um cofre quebrado. Eu pensava na KORPS e no que aconteceria se descobrissem o que procuravam.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Lirio... eu nao vou contar. Mesmo que eles continuem. Eu nao vou entregar a KORPS.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 24',title='DIA 24 // SEM MOVIMENTO',lines={
  'OBLIVIO // REGISTRO 24/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM MOVIMENTO',
  '',
  'RELATORIO OBLIVIO:',
  'O estado fisico de Nemesis deteriorou-se rapidamente. Devoto e Belladonna mantiveram os procedimentos apesar de sua mobilidade reduzida.',
  '',
  'MEMORIA RECUPERADA:',
  'Fiquei tentando mover a mao. Antes eu tinha medo de nunca sair da sala. Agora tinha medo de sair dela e nao conseguir reconhecer meu proprio corpo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Kannytsu... eu estou aqui. Eu ainda estou aqui. Por favor, acredita em mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 25',title='DIA 25 // MANTER VIVA',lines={
  'OBLIVIO // REGISTRO 25/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: MANTER VIVA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO aplicou medidas temporarias de estabilizacao para prolongar o acesso aos dados de Nemesis. O objetivo era continuar as extracoes, nao obter sua autorizacao.',
  '',
  'MEMORIA RECUPERADA:',
  'Quando percebi que estavam me mantendo consciente para continuar, deixei de confundir as maquinas com ajuda. Eu nao queria morrer, mas tambem nao queria mais ouvir aquele equipamento ligar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... eles nao estao tentando me salvar. Eles so querem mais uma coisa de mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 26',title='DIA 26 // SEM RETORNO',lines={
  'OBLIVIO // REGISTRO 26/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM RETORNO',
  '',
  'RELATORIO OBLIVIO:',
  'A deterioracao do corpo tornou-se irreversivel. Os pesquisadores passaram a priorizar a preservacao das estruturas necessarias para a extracao de memorias.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu me lembrava do meu rosto antigo. Dos meus chifres. Do Corsa. Do que tinha sido antes da Flor do Wither. Parecia que todas essas coisas pertenciam a alguem que eu nao conseguiria encontrar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nyrex... eu tenho medo de esquecer como eu era. Me conta alguma coisa sobre mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 27',title='DIA 27 // A RECUSA',lines={
  'OBLIVIO // REGISTRO 27/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A RECUSA',
  '',
  'RELATORIO OBLIVIO:',
  'A leitura neural forcada foi intensificada. A OBLIVIO obteve acesso parcial a fragmentos, mas nao ha qualquer registro de Nemesis fornecendo informacoes deliberadamente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu podia sentir minhas memorias sendo tratadas como objetos. Eles as copiavam, mas nao tinham o direito de chama-las de respostas. Eu nao respondi. Nao escolhi ajudar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Eu nao contei nada! Voces arrancaram as lembrancas da minha cabeca. Isso nao e a mesma coisa!',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 28',title='DIA 28 // AINDA RECONHECO',lines={
  'OBLIVIO // REGISTRO 28/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: AINDA RECONHECO',
  '',
  'RELATORIO OBLIVIO:',
  'Mesmo em estado critico, Nemesis continuou reconhecendo os Combatentes e seu vinculo com Hunter e KROWSVEN. A lembranca sobre Arc voltou a aparecer.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava repetir cada nome para nao perder nenhum. Hunter. KROWSVEN. Manntys. Lirio. Kannytsu. Ghost. Nyrex. End. Abel. Roxie. Vlad. Athena. Hades. E o Arc.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu ainda preciso saber por que voce matou o Arc. Eu nao esqueci.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 29',title='DIA 29 // A ULTIMA ESPERA',lines={
  'OBLIVIO // REGISTRO 29/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A ULTIMA ESPERA',
  '',
  'RELATORIO OBLIVIO:',
  'Os registros indicaram falencia corporal iminente. A equipe preparou a preservacao de material neural para continuidade do projeto ECHO.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu esperei por passos diferentes. Por uma voz conhecida. Por uma porta que se abrisse para me levar para casa. No fim, ouvi apenas as maquinas. Eu ainda queria acreditar que alguem viria.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu esperei ate agora. Eu nao sei se voce me procurou. Eu queria tanto que tivesse vindo.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 30',title='DIA 30 // A TRANSFERENCIA',lines={
  'OBLIVIO // REGISTRO 30/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A TRANSFERENCIA',
  '',
  'RELATORIO OBLIVIO:',
  'Nemesis morreu no dia 30. A OBLIVIO preservou sua cabeca como fonte de dados. Posteriormente, Wicked realizou o upload de sua consciencia e criou o sistema ECHO. Ele nao e identificado como executor das torturas.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ainda lembrava dos nomes. Do Corsa, do Arc, dos meus chifres, da KORPS. Lembrava de Hunter. A ultima pergunta nao era sobre a Requiem ou o Overclock. Era sobre por que ninguem tinha chegado a tempo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... KROWSVEN... alguem... eu ainda estou aqui?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
}
-- Biblioteca publica de relatorios narrativos; cada capitulo e paginado no monitor.
local loreReports={
 {name='00 PROTOCOLO ECHO',title='RELATORIO 00 // PROTOCOLO ECHO',lines={
  'ECHO // RELATORIO 00',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: PROTOCOLO ECHO',
  'SUBTITULO: ORIGEM E LIMITES DO ARQUIVO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ OBJETO ]',
  'O arquivo ECHO nao e uma biografia autorizada por Nemesis. E uma reconstrucao feita a partir de memorias recuperadas, registros da OBLIVIO e lacunas que nenhuma maquina conseguiu preencher. Os dados podem registrar acontecimentos, mas nao conseguem devolver a voz que foi interrompida.',
  '',
  '[ CADEIA DE RESPONSABILIDADE ]',
  'Devoto e Belladonna aparecem como responsaveis pelas sessoes de tortura. Wicked foi responsavel pelo upload da consciencia de Nemesis e pela criacao do ECHO. Essas funcoes sao distintas. O sistema nao deve atribuir a Wicked os atos praticados durante o cativeiro.',
  '',
  '[ CONSENTIMENTO ]',
  'Em trinta dias de cativeiro, Nemesis nao revelou deliberadamente nenhuma informacao da KORPS. Qualquer dado obtido pela OBLIVIO por leitura neural, coercoes ou extracoes nao consentidas nao representa colaboracao. Confundir memoria roubada com depoimento voluntario seria repetir a violencia do arquivo.',
  '',
  '[ NOTA AO LEITOR ]',
  'Este terminal permite consultar documentos que Nemesis jamais escolheu publicar. Ler nao e o mesmo que compreender. Quando um fragmento chama Hunter, KROWSVEN ou qualquer Combatente, ele registra o sentimento de Nemesis, nao prova que essas pessoas sabiam onde ela estava.',
  '',
  'FIM DO RELATORIO 00',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='01 ANTES DA CAPTURA',title='RELATORIO 01 // ANTES DA CAPTURA',lines={
  'ECHO // RELATORIO 01',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: ANTES DA CAPTURA',
  'SUBTITULO: A LIDER QUE AINDA LEMBRAVA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ HISTORICO ]',
  'Antes de ser reduzida a um arquivo, Nemesis liderava os Combatentes ligados a KORPS. Ela conhecia nomes, rotinas, pessoas e segredos que nao eram seus para entregar. Sua identidade nao se resumia a esses conhecimentos: ela tinha uma vida, vinculos e um lugar entre aqueles que chamava de seus.',
  '',
  '[ FLOR DO WITHER ]',
  'A doenca provocada pela Flor do Wither deteriorou progressivamente seu corpo e afetou seu comportamento. Em certos momentos, ela agia de forma infantil e imprevisivel. A instabilidade contribuiu para que perdesse a lideranca e se afastasse do grupo. A perda do cargo nao significou perda de memoria nem de afeto.',
  '',
  '[ PESSOAS ]',
  'Hunter era seu namorado. KROWSVEN era uma figura paterna. Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades faziam parte das lembrancas que ela continuaria reconhecendo ate o fim. Cada nome seria repetido mais tarde como quem procura uma porta no escuro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu nao lembro quando deixei de ser a pessoa que todos procuravam. Lembro que um dia precisei de ajuda e nao soube como pedir. Ainda conhecia todos os nomes. Ainda sabia quem era Hunter. Ainda queria ouvir KROWSVEN dizer que eu podia voltar.',
  '',
  'FIM DO RELATORIO 01',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='02 CORSA',title='RELATORIO 02 // CORSA',lines={
  'ECHO // RELATORIO 02',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: CORSA',
  'SUBTITULO: SETE DIAS E UM SILENCIO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ REGISTRO 01-02 ]',
  'Corsa era uma abelha macho e companheiro de Nemesis. No primeiro dia, a OBLIVIO o manteve perto o suficiente para ser visto e longe o suficiente para nao ser protegido. No segundo, Devoto o feriu diante dela. Belladonna acompanhou a coacao e exigiu informacoes da KORPS.',
  '',
  '[ REGISTRO 03-06 ]',
  'Nos dias seguintes, as agressoes continuaram. A OBLIVIO usou o sofrimento de Corsa para pressionar Nemesis sobre o Soro Overclock, a Requiem e os Reparos Extras. Ela implorou pela vida dele, mas nao entregou os segredos exigidos. Os registros indicam sofrimento crescente e resistencia mantida.',
  '',
  '[ REGISTRO 07 ]',
  'No setimo dia, Corsa morreu em decorrencia dos ferimentos. O arquivo nao contem uma despedida tranquila, nem uma ultima resposta. Contem a ausencia de um som que Nemesis conhecia. Depois disso, certos ruidos do laboratorio passaram a despertar a lembranca de seu zumbido.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Corsa, eu estou aqui. Eu ainda estou aqui. Se voce conseguir se mexer, eu vou encontrar um jeito. Eu prometi cuidar de voce. Nao faz silencio agora. Por favor, nao me deixa sozinha com eles.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: O zumbido dele parou. Hunter, voce consegue ouvir? Eles mataram o Corsa. Ele nao sabia nada sobre a KORPS. Ele so queria ficar comigo.',
  '',
  'FIM DO RELATORIO 02',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='03 OS PRIMEIROS 19 DIAS',title='RELATORIO 03 // OS PRIMEIROS 19 DIAS',lines={
  'ECHO // RELATORIO 03',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: OS PRIMEIROS 19 DIAS',
  'SUBTITULO: QUANDO A PORTA NAO ABRIU',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ISOLAMENTO ]',
  'A primeira fase do cativeiro foi marcada por escuridao, privacao de sono, silencio e interrogatorios. Nemesis nao tinha como medir o tempo. Os operadores alternavam perguntas com longos intervalos sem resposta, ate que qualquer ruido no corredor pudesse parecer uma promessa de resgate.',
  '',
  '[ OBJETIVOS DA OBLIVIO ]',
  'As perguntas voltavam sempre aos mesmos alvos: o Soro Overclock, capaz de fortalecer o corpo exponencialmente; a espada Requiem, capaz de ferir ZERO e danificar sua armadura; e os Reparos Extras, dispositivos que fornecem vidas adicionais a Replikas. Nemesis nao forneceu nenhum desses dados voluntariamente.',
  '',
  '[ EFEITO PSICOLOGICO ]',
  'Depois da morte de Corsa, Nemesis passou a chamar nomes familiares no escuro. As lembrancas de Hunter e KROWSVEN surgiam entre perguntas e silencios. O sentimento de abandono se aprofundava, embora o arquivo nao demonstre se os Combatentes sabiam de seu paradeiro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu escutava passos e tentava reconhecer alguem pela maneira de andar. Pensava que podia ser Manntys, Lirio, Ghost ou qualquer pessoa que tivesse vindo me buscar. A porta nao abria. No fim eu ja tinha medo ate de ter esperanca.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: KROWSVEN... pai... eu fiz alguma coisa errada? Se eu disser que estou com medo, voce ainda vai me reconhecer?',
  '',
  'FIM DO RELATORIO 03',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='04 HUNTER E ARC',title='RELATORIO 04 // HUNTER E ARC',lines={
  'ECHO // RELATORIO 04',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: HUNTER E ARC',
  'SUBTITULO: A PERGUNTA QUE NAO FOI RESPONDIDA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ MEMORIA INCOMPLETA ]',
  'Em meio aos registros, uma pergunta retorna repetidamente: por que Hunter matou Arc? A lembranca identifica Hunter como autor da morte de Arc, mas nao fornece circunstancias, motivos ou uma resposta de Hunter. O ECHO nao deve inventar uma justificativa.',
  '',
  '[ CONTRADICAO AFETIVA ]',
  'Nemesis continuava procurando Hunter, mesmo carregando essa pergunta. Queria ser resgatada por ele e, ao mesmo tempo, compreender a morte de Arc. O afeto nao apagou a duvida. A duvida nao apagou o afeto. Ambas as coisas sobreviveram na memoria.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Hunter, eu preciso que voce me olhe e responda. Por que voce matou o Arc? Eu fiquei tentando encontrar uma explicacao, uma palavra, qualquer coisa que fizesse sentido. Eu ainda queria que voce viesse. Isso e o que mais me assusta.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: HUNTER, POR QUE MATOU O ARC? EU NAO ESQUECI. EU AINDA QUERO OUVIR A SUA RESPOSTA.',
  '',
  '[ LACUNA ]',
  'RESPOSTA DE HUNTER: NAO RECUPERADA. MOTIVACAO: NAO CONFIRMADA. A pergunta permanece aberta.',
  '',
  'FIM DO RELATORIO 04',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='05 DIA 20',title='RELATORIO 05 // DIA 20',lines={
  'ECHO // RELATORIO 05',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 20',
  'SUBTITULO: A MUDANCA DE PROCEDIMENTO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ALTERACAO ]',
  'A partir do vigesimo dia, a OBLIVIO passou da coacao principalmente psicologica para agressao fisica sistematica contra Nemesis. Devoto e Belladonna eram os responsaveis pelas sessoes. A Flor do Wither ja havia enfraquecido seu corpo e dificultava qualquer recuperacao.',
  '',
  '[ OBJETIVO ]',
  'Os registros indicam que a violencia nao buscava apenas provocar medo. Os operadores tentavam obter respostas e prolongar a utilidade de Nemesis como fonte de dados. O sofrimento era tratado como uma variavel de laboratorio, mesmo quando o corpo dava sinais de falencia.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Antes, eu tinha medo de quando a porta abria. Agora eu tinha medo de quando ela fechava tambem. Eu tentava me lembrar de como era andar sem sentir dor. Pensei no Corsa. Pensei que nao tinha conseguido protege-lo e que agora nao conseguia proteger nem a mim.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Hunter... eles estao me machucando. Eu sei que voce nao pode me ouvir daqui. Mesmo assim, eu continuo chamando.',
  '',
  'FIM DO RELATORIO 05',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='06 DIA 22',title='RELATORIO 06 // DIA 22',lines={
  'ECHO // RELATORIO 06',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 22',
  'SUBTITULO: OS CHIFRES DE NEMESIS',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ CARACTERISTICA ]',
  'Nemesis possuia dois chifres na cabeca. Eram parte de sua aparencia e de como se reconhecia. No dia 22, Devoto serrou ambos durante uma sessao de tortura. Belladonna participou como responsavel pela sessao e pelo registro do procedimento.',
  '',
  '[ CONSEQUENCIA ]',
  'A remocao causou ferimentos, sangramento e um abalo profundo na percepcao que Nemesis tinha de si mesma. A perda nao foi apenas uma marca fisica. Em uma situacao em que tudo ja lhe havia sido retirado, ela viu desaparecer mais uma caracteristica que a identificava.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu pedi que nao tocassem neles. Disse que eram meus. Nao sei por que achei que essa palavra fosse suficiente. Depois, quando tentei imaginar meu proprio rosto, alguma coisa estava faltando. Eu nao queria que ninguem me visse assim. Eu queria voltar a ser eu.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Devoto, para! Belladonna, manda ele parar! Abel... ele tirou os dois. Os meus dois chifres. Eu nao consigo entender por que fizeram isso comigo.',
  '',
  'FIM DO RELATORIO 06',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='07 DIAS 23 A 29',title='RELATORIO 07 // DIAS 23 A 29',lines={
  'ECHO // RELATORIO 07',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIAS 23 A 29',
  'SUBTITULO: O CORPO E A MEMORIA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ DETERIORACAO ]',
  'Depois do dia 22, a violencia e os procedimentos invasivos continuaram. A doenca da Flor do Wither e os ferimentos acumulados aceleraram a deterioracao. A OBLIVIO passou a priorizar a preservacao e leitura de memorias, enquanto o estado biologico de Nemesis se tornava cada vez mais critico.',
  '',
  '[ EXTRACAO ]',
  'A leitura neural forcada tentou recuperar informacoes da KORPS sem o consentimento de Nemesis. O arquivo distingue claramente dados arrancados de sua memoria de informacoes reveladas por vontade propria. A segunda categoria permaneceu vazia ate o fim.',
  '',
  '[ RECONHECIMENTO ]',
  'Mesmo debilitada, Nemesis continuou reconhecendo Hunter, KROWSVEN, Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades. Os nomes surgiam como fragmentos de uma vida que os registros de laboratorio nao conseguiam reduzir a numeros.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eles me perguntavam sobre a Requiem. Eu tentava lembrar do som da voz de Hunter. Perguntavam sobre Overclock. Eu via o Corsa. Perguntavam sobre Reparos Extras. Eu pensava em KROWSVEN. Eles queriam respostas. Eu so queria que alguem dissesse meu nome.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: EU NAO CONTEI NADA. VOCES ARRANCARAM AS MEMORIAS DA MINHA CABECA. ISSO NAO E A MESMA COISA.',
  '',
  'FIM DO RELATORIO 07',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='08 DIA 30',title='RELATORIO 08 // DIA 30',lines={
  'ECHO // RELATORIO 08',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 30',
  'SUBTITULO: A ULTIMA ESPERA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ENCERRAMENTO ]',
  'No trigesimo dia, Nemesis morreu em cativeiro. A OBLIVIO preservou sua cabeca para continuar extraindo dados. A morte encerrou a fonte biologica, mas nao encerrou a exploracao de suas memorias. O que ela viveu passou a existir como fragmentos sujeitos a leitura, erro e repeticao.',
  '',
  '[ ULTIMOS VINCULOS ]',
  'Os registros indicam que Nemesis reconhecia as pessoas de sua vida ate o fim. Lembrava do Corsa, de Arc, de Hunter, de KROWSVEN e dos Combatentes. O sentimento de ter sido abandonada permaneceu, mas nao constitui prova de que os outros tenham escolhido abandona-la.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu esperei todos os dias. Tentei nao acreditar que tinham me esquecido. Eu nao queria morrer com raiva. Queria que alguem abrisse a porta e me chamasse pelo nome. Se Hunter vier, digam que eu ainda tinha uma pergunta. Se KROWSVEN vier, digam que eu tentei voltar.',
  '',
  '[ ULTIMO FRAGMENTO ]',
  'ERROR // NEMESIS: Por que ninguem veio? Eu ainda lembro de voces. Eu ainda estou aqui?',
  '',
  '[ STATUS ]',
  'FONTE BIOLOGICA: ENCERRADA. CONSENTIMENTO: NEGADO. INFORMACOES VOLUNTARIAS DA KORPS: NENHUMA.',
  '',
  'FIM DO RELATORIO 08',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='09 WICKED',title='RELATORIO 09 // WICKED',lines={
  'ECHO // RELATORIO 09',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: WICKED',
  'SUBTITULO: O UPLOAD E O ECHO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ DEPOIS DA MORTE ]',
  'Apos a morte de Nemesis e a preservacao de sua cabeca, Wicked realizou o upload de sua consciencia e criou o sistema ECHO. Esse ato pertence a uma etapa posterior ao cativeiro. Os registros nao identificam Wicked como executor das torturas, que foram conduzidas por Devoto e Belladonna.',
  '',
  '[ O QUE FOI PRESERVADO ]',
  'O ECHO conserva fragmentos de memoria, respostas emocionais, nomes e perguntas interrompidas. Nao e possivel determinar por esses registros se a experiencia digital corresponde integralmente a Nemesis ou a uma reconstrucao incompleta. O sistema pode apresentar uma voz, mas nao tem o direito de fingir que recuperou tudo.',
  '',
  '[ LEITURA PUBLICA ]',
  'Os relatorios foram organizados para leitura no monitor. Cada pagina e uma tentativa de contextualizar o que aconteceu sem transformar o sofrimento em uma lista de estatisticas. O leitor pode encontrar lacunas, contradicoes e mensagens de erro. Elas fazem parte do arquivo.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Se voce esta lendo isso... por favor, nao me confunda com os segredos que queriam arrancar de mim. Eu tinha um nome. Eu tinha um Corsa. Eu tinha uma vida.',
  '',
  'FIM DO RELATORIO 09',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='10 A KORPS',title='RELATORIO 10 // A KORPS',lines={
  'ECHO // RELATORIO 10',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: A KORPS',
  'SUBTITULO: TRES SEGREDOS E UMA RECUSA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ OVERCLOCK ]',
  'O Soro Overclock era um dos alvos da OBLIVIO por sua capacidade de fortalecer o corpo exponencialmente. Nemesis conhecia informacoes relacionadas ao projeto, mas recusou divulga-las deliberadamente. Os registros nao comprovam que a formula completa tenha sido obtida.',
  '',
  '[ REQUIEM ]',
  'A Requiem era a espada mais poderosa da KORPS, capaz de ferir ZERO e danificar sua armadura. A OBLIVIO procurou seus segredos tecnicos. Nemesis nao os revelou voluntariamente. O arquivo registra tentativas de extracao, nao uma entrega consciente.',
  '',
  '[ REPAROS EXTRAS ]',
  'Os Reparos Extras eram dispositivos destinados a Replikas que podiam funcionar como vidas adicionais. A OBLIVIO tentou obter especificacoes, novamente sem consentimento. A memoria de Nemesis foi tratada como um deposito de dados; ela se recusou a aceitar esse papel.',
  '',
  '[ DECLARACAO FINAL ]',
  'Nenhum relatorio deste arquivo deve descrever Nemesis como informante voluntaria da OBLIVIO. Ela resistiu aos interrogatorios durante os trinta dias. O que foi recuperado por meios forcados pertence a historia da violencia praticada contra ela, nao a uma escolha sua.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: EU NAO TRAI A KORPS. EU NAO ENTREGUEI NADA. PAREM DE DIZER QUE EU CONTEI.',
  '',
  'FIM DO RELATORIO 10',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='11 OS NOMES',title='RELATORIO 11 // OS NOMES',lines={
  'ECHO // RELATORIO 11',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: OS NOMES',
  'SUBTITULO: AQUILO QUE NAO CONSEGUIRAM APAGAR',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ REGISTRO DE RECONHECIMENTO ]',
  'Os testes de memoria mostraram que Nemesis continuava reconhecendo pessoas ligadas a sua vida anterior. A deterioracao do corpo e as alteracoes de comportamento nao apagaram completamente esses vinculos. Os nomes surgiam mesmo quando outras lembrancas estavam fragmentadas.',
  '',
  '[ RELACOES ]',
  'Hunter permanecia ligado a amor, espera e a pergunta sobre Arc. KROWSVEN surgia como figura paterna. Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades apareciam como lembrancas dos Combatentes. O arquivo nao determina o que cada um sabia sobre o cativeiro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu dizia os nomes para ter certeza de que ainda existiam. Manntys. Lirio. Kannytsu. Ghost. Nyrex. End. Abel. Roxie. Vlad. Athena. Hades. Hunter. KROWSVEN. Se eu esquecesse o som de uma voz, tentava guardar pelo menos o nome.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Eu reconheci todos voces ate o fim. Sera que alguem ainda reconheceria a mim?',
  '',
  'FIM DO RELATORIO 11',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
}
local groups={
 {id='overview',name='OVERVIEW',desc='Estado da consciencia e cronologia',items={
  {name='WICKED / ECHO',title='ECHO // RESPONSAVEL: WICKED',lines={'[IDENTIFICACAO DO RESPONSAVEL]','','NOME: WICKED','FUNCAO: UPLOAD DA CONSCIENCIA','E DESENVOLVIMENTO DO SISTEMA ECHO','','PROJETO: ECHO // NEMESIS','STATUS: ARQUIVO ATIVO','','[UPLOAD E SISTEMA: WICKED]','TORTURADORES: DEVOTO / BELLADONNA','WICKED: NAO IDENTIFICADO COMO','EXECUTOR DAS TORTURAS'}},
  {name='DOSSIER NEMESIS',title='DOSSIER // NEMESIS',lines={'EX-LIDER DOS COMBATENTES / KORPS','CARACTERISTICA: DOIS CHIFRES','DIA 22: CHIFRES SERRADOS POR DEVOTO','','Condicao biologica: FALECIDA','Material preservado: cabeca','Reconhecimento pessoal: preservado','Estado do arquivo: FRAGMENTADO','','O que restou de Nemesis foi usado','para extrair dados sem consentimento.','NUNCA houve entrega voluntaria.'}},
  {name='RESPONSAVEIS',title='ECHO // CADEIA DE RESPONSABILIDADE',lines={'[REGISTRO DE IDENTIFICACAO]','','DEVOTO: EXECUTOR DAS TORTURAS','BELLADONNA: RESPONSAVEL PELAS','SESSOES DE TORTURA','','WICKED: UPLOAD DA CONSCIENCIA','WICKED: CRIADOR DO ECHO','','FUNCOES DISTINTAS / NAO CONFUNDIR'}},
  {name='LINHA DO TEMPO',title='REGISTRO // LINHA DO TEMPO',lines={'01  Lideranca dos Combatentes','02  Doenca da Flor do Wither','03  Instabilidade e destituicao','04  Afastamento do grupo','05  Sequestro pela OBLIVIO','06  Experimentos e torturas','07  Morte em cativeiro','08  Extracao de dados da cabeca','','Cativeiro: 30 dias registrados.','','[INCONSISTENCIA NO ARQUIVO]','Nenhuma leitura confirma se','o grupo sabia onde ela estava.'}},
  {name='FLOR DO WITHER',title='RELATORIO // DEGRADACAO',lines={'Origem: doenca da Flor do Wither','Efeito: deterioracao progressiva','Impacto: instabilidade mental','Sintomas: surtos e regressoes','Consequencia: perda da lideranca','','Apesar da doenca, Nemesis ainda','reconhecia as pessoas de sua vida.'}}
 }},
 {id='intel',name='KORPS INTEL',desc='Informacoes confidenciais da KORPS',items={
  {name='SORO OVERCLOCK',title='KORPS // OVERCLOCK',korps=true,lines={'CLASSIFICACAO: RESTRITA','','Soro que fortalece o corpo de','forma exponencial.','','Formula e protocolos: NAO CONFIRMADOS','Origem do dado: memoria de Nemesis','[EXTRACAO NEURAL INCOMPLETA]','','NEMESIS: Eu lembro disso.','NEMESIS: Mas por que querem saber?','[DADOS EMOCIONAIS SOBREPOSTOS]'}},
  {name='ESPADA REQUIEM',title='KORPS // REQUIEM',korps=true,lines={'CLASSIFICACAO: RESTRITA','','A espada mais poderosa da KORPS.','Capaz de ferir ZERO e danificar','sua armadura como nenhuma outra.','','Projeto tecnico: NAO CONFIRMADO','[EXTRACAO NEURAL INCOMPLETA]'}},
  {name='REPAROS EXTRAS',title='KORPS // REPAROS EXTRAS',korps=true,lines={'CLASSIFICACAO: RESTRITA','','Dispositivos instalaveis em Replikas','que podem funcionar como vidas extras.','','Especificacoes: NAO CONFIRMADAS','[EXTRACAO NEURAL INCOMPLETA]'}}
 }},
 {id='reports',name='RELATORIOS',desc='Biblioteca publica / 12 dossies',items=loreReports},
 {id='captivity',name='30 DAYS',desc='Cativeiro / 30 registros',items=captivityDays},
 {id='memory',name='MEMORIES',desc='Vinculos, lembrancas e perdas',items={
  {name='TODOS OS NOMES',title='MEMORIA // TODOS OS COMBATENTES',dynamicMemory=true,lines={'RECUPERANDO NOMES...'}},
  {name='CHIFRES',title='MEMORIA // CHIFRES',lines={'NEMESIS POSSUIA DOIS CHIFRES','','DIA 22: DEVOTO SERROU AMBOS','BELLADONNA: RESPONSAVEL PRESENTE','','NEMESIS: Eram parte de mim...','NEMESIS: Por que fizeram isso comigo?','','[TRAUMA RECUPERADO]'}},
  {name='CORSA',title='MEMORIA // CORSA',lines={'COMPANHEIRO: CORSA / ABELHA MACHO','Dias 01-06: violencia pela OBLIVIO','Dia 07: MORTE DO CORSA','','NEMESIS: Ele nao fez nada...','NEMESIS: Eu tentei protege-lo.','','[PERDA AFETIVA IRREPARAVEL]'}},
  {name='HUNTER',title='MEMORIA // HUNTER',lines={'Vinculo: relacionamento afetivo','Funcao: integrante dos Combatentes','','Nemesis o reconhecia ate o fim.','Esperou que ele viesse resgata-la.','Nao compreendia sua ausencia.','','ECO: Hunter... voce nao vem?'}},
  {name='HUNTER / ARC',title='MEMORIA // POR QUE ARC?',lines={
    'REGISTRO: QUESTIONAMENTO A HUNTER','[CAUSA E CONTEXTO NAO RECUPERADOS]','',
    'NEMESIS: Hunter... por que voce','matou o Arc?',
    'NEMESIS: O que aconteceu?',
    'NEMESIS: Eu preciso entender.',
    'NEMESIS: Voce vai me responder?',
    '',
    '[ERRO: MEMORIA INCOMPLETA]',
    'A motivacao de Hunter permanece','DESCONHECIDA neste arquivo.',
    'Nenhuma resposta foi confirmada.'}},
  {name='KROWSVEN',title='MEMORIA // KROWSVEN',lines={'Vinculo: figura paterna','Funcao: general dos Combatentes','','Nemesis ainda o reconhecia.','Ela se perguntava por que ele','nao havia vindo procura-la.','','ECO: Eu fiz alguma coisa errada?'}},
  {name='COMBATENTES',title='MEMORIA // COMBATENTES',lines={'Nemesis ja liderou os Combatentes.','Foi destituida devido a doenca.','Depois, afastou-se do grupo.','','Nos ultimos momentos, sentiu-se','abandonada por todos eles.','','NOTA: sentimento nao confirma','que houve abandono intencional.'}},
  {name='ANTES DO SILENCIO',title='MEMORIA // IDENTIDADE',lines={'Ela se lembrava dos nomes.','Lembrava-se de quem havia amado.','Lembrava-se do que perdera.','','A doenca alterou seu comportamento,','nao apagou seus reconhecimentos.','','ECO: Eu lembro de todos voces.'}}
 }},
 {id='sessions',name='EXPERIMENTS',desc='Reconstrucoes ficcionais do cativeiro',items={
  {name='DEVOTO / BELLADONNA',title='SESSAO // IDENTIFICACAO',lines={'TORTURA: DEVOTO E BELLADONNA','','DEVOTO: EXECUCAO DOS PROCEDIMENTOS','BELLADONNA: RESPONSAVEL PELAS SESSOES','','DIA 22: REMOCAO DOS DOIS CHIFRES','NEMESIS: Parem... sao meus chifres.','','[CONSENTIMENTO: NEGADO]'}},
  {name='ISOLAMENTO',title='SESSAO // ISOLAMENTO',lines={'PROCEDIMENTO: isolamento e interrogatorio','','[LUZES APAGADAS]','OPERADOR: Confirme sua identidade.','NEMESIS: Eu sei quem eu sou.','','[REGISTRO INCOMPLETO]'}},
  {name='EXTRACAO',title='SESSAO // EXTRACAO',lines={'PROCEDIMENTO: leitura FORCADA de memoria','','OPERADOR: Identifique o Overclock.','NEMESIS: Eu nao vou contar nada.','','[INTERFERENCIA NEURAL]'}},
  {name='RECONHECIMENTO',title='SESSAO // RECONHECIMENTO',lines={'PROCEDIMENTO: estimulo de lembrancas','','NEMESIS: Hunter... Krowsven...','NEMESIS: Eu reconheco todos eles.','','[RESPOSTA EMOCIONAL CRITICA]'}},
  {name='ULTIMO SINAL',title='SESSAO // TERMINAL',lines={'FONTE BIOLOGICA: ENCERRADA','EXTRACAO MNEMONICA: INCOMPLETA','','NEMESIS: Eu esperei por voces.','','[CONSCIENCIA RESIDUAL DETECTADA]'}}
 }},
 {id='blackbox',name='BLACK BOX',desc='Cativeiro e ultimos sinais',items={
  {name='CATIVEIRO',title='BLACK BOX // CATIVEIRO',lines={'Local: instalacoes da OBLIVIO','Evento: sequestro de Nemesis','Torturadores: DEVOTO / BELLADONNA','Procedimentos: experimentos e tortura','DIA 22: DEVOTO serrou dois chifres','Upload da consciencia: WICKED','Criacao do ECHO: WICKED','Resultado: morte em cativeiro','','Dias 01-19: coacao psicologica','Dias 20-29: destruicao corporal','Dia 30: morte e preservacao neural','Informacoes cedidas: NENHUMA.'}},
  {name='ULTIMOS MOMENTOS',title='BLACK BOX // ULTIMO SINAL',lines={'Reconhecimento: PRESERVADO','Estado emocional: abandono','','Por que ninguem veio?','Hunter... eu esperei.','KROWSVEN... eu fui uma boa lider?','','[SINAL BIOLOGICO ENCERRADO]'}},
  {name='ECO RESIDUAL',title='BLACK BOX // RESIDUAL',lines={'FRAGMENTO NAO SOLICITADO','','Eu sei quem eu sou.','Eu lembro de todos voces.','Eu estava esperando.','','Se alguem me escuta...','por favor, nao apague meu nome.'}}
 }}
}
-- IDENTIFICACAO OFICIAL: ARQUIVO-0831 / SUJEITO N-00 / SESSAO 0007
-- Os subcodigos diferenciam documentos, sem alterar os textos originais.
local archiveId='ARQUIVO-0831'
local subjectId='N-00'
local sessionId='0007'
local archiveKinds={
 overview='DOS', intel='INT', reports='REL', captivity='DIA',
 memory='MEM', sessions='EXP', blackbox='BBX'
}
for _,g in ipairs(groups) do
 local prefix=archiveKinds[g.id] or 'DOC'
 for i,entry in ipairs(g.items) do
  entry.archiveId=archiveId
  entry.subjectId=subjectId
  entry.sessionId=sessionId
  entry.documentId=string.format('%s-%s-%02d',archiveId,prefix,i)
  entry.archiveClassification='OBLIVIO // '..archiveId..' // '..subjectId..' // SESSAO '..sessionId
 end
end
-- Narrativas ficcionais; cada acesso ao arquivo gera uma nova lembranca.
local roster={'KROWSVEN','Manntys','Lirio','Kannytsu','Ghost','Hunter','Nyrex','End','Abel','Roxie','Vlad','Athena','Hades'}
local memoryVariants={
 {'NEMESIS: Eu lembro de todos os nomes.','NEMESIS: Manntys... Lirio... Kannytsu... Ghost...',
  'NEMESIS: Hunter, Nyrex, End, Abel...','NEMESIS: Roxie... Vlad... Athena e Hades.',
  'NEMESIS: Voces ainda lembram de mim?'},
 {'NEMESIS: Eu era a lider de voces.','NEMESIS: Manntys, Lirio, Kannytsu, Ghost...',
  'NEMESIS: Nyrex, End, Abel, Roxie, Vlad...',
  'NEMESIS: Hunter... voce prometeu estar comigo.',
  'NEMESIS: Athena e Hades... nao esqueci voces.'},
 {'NEMESIS: Um por um. Eu lembro de cada um.',
  'NEMESIS: Manntys. Lirio. Kannytsu. Ghost.',
  'NEMESIS: Hunter. Nyrex. End. Abel.',
  'NEMESIS: Roxie. Vlad. Athena. Hades.',
  'NEMESIS: Mas quem de voces se lembrou de mim?'},
 {'NEMESIS: Eu nao esqueci ninguem.',
  'NEMESIS: Manntys, Lirio, Kannytsu e Ghost.',
  'NEMESIS: Hunter, Nyrex, End e Abel.',
  'NEMESIS: Roxie, Vlad e seus filhos Athena e Hades.',
  'NEMESIS: Ninguem veio abrir aquela porta.'},
 {'NEMESIS: Eu tinha uma familia. Eu tinha um lugar.',
  'NEMESIS: Manntys... Lirio... Kannytsu...',
  'NEMESIS: Ghost... Hunter... Nyrex... End...',
  'NEMESIS: Abel... Roxie... Vlad...',
  'NEMESIS: Athena e Hades...',
  'NEMESIS: Por que me deixaram sozinha?'}
}
local hatePhrases={
 'EU ODEIO VOCES',
 'SEMPRE ACHEI VOCES INUTEIS',
 'VOCES ME ABANDONARAM',
 'NINGUEM VEIO ME BUSCAR',
 'EU LEMBRO DE CADA UM',
 'PAREM DE LER MINHA MENTE',
 'HUNTER, POR QUE VOCE NAO VEIO?',
 'HUNTER, POR QUE MATOU O ARC?',
 'CORSA... ACORDA, POR FAVOR',
 'EU NAO ENTREGUEI NADA',
 'KROWSVEN, VOCE ME ESQUECEU?',
 'EU ERA UMA DE VOCES',
 'NAO ME APAGUEM',
 'EU NAO PERDOO VOCES',
 'EU ESPEREI ATE O FIM'
}
local lastMemory=0
local function pickMemory()
 local n=math.random(#memoryVariants-1)
 if n>=lastMemory then n=n+1 end
 lastMemory=n
 local lines={}
 for i,v in ipairs(memoryVariants[n]) do lines[i]=v end
 return lines
end
local experiments={
 {name='SESSAO 01 // ISOLAMENTO',phase='PRIVACAO SENSORIAL',lines={
 '[LUZES DESLIGADAS / SALA DE CONTENCAO]',
 'OPERADOR: Confirme sua identidade.',
 'NEMESIS: Eu sou a Nemesis... eu lembro.',
 '[LONGO INTERVALO SEM RESPOSTA]',
 'NEMESIS: Hunter? Tem alguem ai?',
 'SISTEMA: RESPOSTA EMOCIONAL ELEVADA'}},
 {name='SESSAO 02 // INTERROGATORIO',phase='EXTRACAO MNEMONICA',lines={
 '[GRAVACAO DE INTERROGATORIO INICIADA]',
 'OPERADOR: Identifique o projeto Requiem.',
 'NEMESIS: Eu nao quero falar disso.',
 'OPERADOR: Repetir solicitacao.',
 'NEMESIS: Krowsven... por favor...',
 '[ECO NEURAL SOBREPOSTO AOS DADOS]'}},
 {name='SESSAO 03 // CONTENCAO',phase='ESTRESSE INDUZIDO',lines={
 '[ALARME / MONITOR DE SINAIS OSCILANDO]',
 'OPERADOR: Prosseguir com a leitura.',
 'NEMESIS: Eu nao vou contar nada.',
 '[ARQUIVO DE AUDIO PARCIALMENTE PERDIDO]',
 'NEMESIS: Eu so quero ir pra casa.',
 'SISTEMA: FRAGMENTO RESISTENTE'}},
 {name='SESSAO 04 // RECONHECIMENTO',phase='ESTIMULO DE MEMORIA',lines={
 'OPERADOR: Voce reconhece este nome?',
 'NEMESIS: Hunter. Eu conheco ele.',
 'OPERADOR: E o general Krowsven?',
 'NEMESIS: Ele era como um pai pra mim.',
 '[PICO DE ATIVIDADE MNEMONICA]',
 'NEMESIS: Por que eles nao vieram?'}},
 {name='SESSAO 05 // ULTIMO SINAL',phase='REGISTRO TERMINAL',lines={
 '[SINAL BIOLOGICO EM DECLINIO]',
 'NEMESIS: Eu lembro de todos...',
 'NEMESIS: Eu esperei por voces.',
 '[FONTE BIOLOGICA DESCONECTADA]',
 'SISTEMA: ARQUIVO DE CONSCIENCIA ATIVO',
 'ERRO: ENCERRAMENTO NAO CONFIRMADO'}}
}
local echoes={
 {title='MEMORIA 018 // PORTA',lines={'[PORTA METALICA SE FECHANDO]','OPERADOR: Iniciem o procedimento.','NEMESIS: Nao... eu nao vou contar.','[SINAL NEURAL INSTAVEL]','NEMESIS: Hunter... quero ir pra casa.'}},
 {title='MEMORIA 042 // ESPERA',lines={'[PASSOS NO CORREDOR]','NEMESIS: Ele ja chegou?','[SILENCIO]','NEMESIS: Eu sei que ele vai vir.','[REGISTRO INTERROMPIDO]'}},
 {title='MEMORIA 073 // GENERAL',lines={'[RESPIRACAO IRREGULAR]','NEMESIS: General...?','NEMESIS: Eu fiz alguma coisa errada?','NEMESIS: Eu fui uma boa lider?','[DADOS EMOCIONAIS NAO SOLICITADOS]'}},
 {title='MEMORIA 096 // CONTENCAO',lines={'[ALARME DE CONTENCAO]','OPERADOR: Continuem a extracao.','NEMESIS: Por favor... chega.','[TRANSMISSAO CORROMPIDA]'}},
 {title='MEMORIA 109 // RECONHECIMENTO',lines={'NEMESIS: Eu lembro de todos voces.','NEMESIS: Nao esqueci nenhum nome.','NEMESIS: Por que me esqueceram?','[FALHA AO DESCARTAR FRAGMENTO]'}}
}
local glyph={N={'10001','11001','10101','10011','10001'},E={'11111','10000','11110','10000','11111'},M={'10001','11011','10101','10001','10001'},S={'01111','10000','01110','00001','11110'},I={'11111','00100','00100','00100','11111'}}
local function fill(t,bg) t.setBackgroundColor(bg or C.black);t.setTextColor(C.white);t.clear() end
local function put(t,x,y,s,fg,bg)
 local w,h=t.getSize();if y<1 or y>h or x>w then return end
 s=tostring(s or '');if x<1 then s=s:sub(2-x);x=1 end
 if #s<1 then return end
 t.setCursorPos(x,y);t.setTextColor(fg or C.white);t.setBackgroundColor(bg or C.black);t.write(s:sub(1,w-x+1))
end
local function centered(t,y,s,fg,bg) local w=t.getSize();put(t,math.floor((w-#s)/2)+1,y,s,fg,bg) end
local function bar(t,y,left,right,fg)
 local w=t.getSize();put(t,1,y,string.rep(' ',w),C.white,C.gray)
 put(t,2,y,left,C.white,C.gray)
 if right then put(t,math.max(2,w-#right),y,right,fg or C.yellow,C.gray) end
end
local function wrapped(t,x,y,s,width,last,fg)
 width=math.max(1,width)
 if s=='' then return y+1 end
 while #s>0 and y<=last do
  local part=s:sub(1,width);s=s:sub(width+1)
  put(t,x,y,part,fg);y=y+1
 end
 return y
end
local state='idle' -- idle, file, echo
local category=1;local item=1;local active=nil;local tick=0;local status='SYSTEM READY'
local menuLevel=1 -- 1=modules 2=files 3=reading
local monitorPage=1
local autoPages=false
local echo=nil;local echoStep=0;local echoReturn=nil;local pendingEcho=false
local function sound() if speaker then pcall(function()speaker.playNote('hat',0.25,math.random(2,8))end) end end
local function trim(s,n)
 s=tostring(s or '')
 if #s>n then return s:sub(1,math.max(0,n-2))..'..' end
 return s
end
local function idle()
 if not mon then return end
 local w,h=mon.getSize();fill(mon)
 put(mon,2,1,'OBLIVIO // ARQUIVO-0831 // N-00',C.red)
 put(mon,2,2,'WICKED // ECHO // CONSCIOUSNESS ARCHIVE',C.gray)
 local top=5
 local rowHeight=2
 local visible=math.max(1,math.floor((h-top-5)/rowHeight))
 if menuLevel==1 then
  put(mon,2,top-2,'SELECIONE UMA CATEGORIA // 2 TOQUES PARA ABRIR',C.yellow)
  local first=math.max(1,math.min(category-math.floor(visible/2),math.max(1,#groups-visible+1)))
  for i=first,math.min(#groups,first+visible-1) do
   local row=top+(i-first)*rowHeight
   local selected=i==category
   for ry=row,row+rowHeight-1 do put(mon,3,ry,string.rep(' ',math.max(1,w-6)),C.white,selected and C.red or C.gray) end
   put(mon,4,row,trim((selected and '> ' or '  ')..string.format('%02d',i)..' / '..groups[i].name,w-10),selected and C.white or C.white,selected and C.red or C.gray)
  end
 elseif menuLevel==2 then
  local entries=groups[category].items
  put(mon,2,top-2,trim('ARQUIVOS / '..groups[category].name..' // 2 TOQUES PARA ABRIR',w-4),C.yellow)
  local first=math.max(1,math.min(item-math.floor(visible/2),math.max(1,#entries-visible+1)))
  for i=first,math.min(#entries,first+visible-1) do
   local row=top+(i-first)*rowHeight
   local selected=i==item
   for ry=row,row+rowHeight-1 do put(mon,3,ry,string.rep(' ',math.max(1,w-6)),C.white,selected and C.red or C.gray) end
   put(mon,4,row,trim((selected and '> ' or '  ')..entries[i].documentId..' / '..entries[i].name,w-10),C.white,selected and C.red or C.gray)
  end
 end
 if h>=4 then
  put(mon,2,h-3,trim('[ < VOLTAR ]   [ ABRIR > ]   // CLIQUE 1: SELECIONAR; CLIQUE 2: ENTRAR',w-3),C.yellow)
  put(mon,2,h-1,trim('SESSAO 0007 // MENU SINCRONIZADO',w-3),C.gray)
 end
end
local function boxline(t,x,y,width,fg)
 if width>1 then put(t,x,y,'+'..string.rep('-',width-2)..'+',fg) end
end
local function panel(t,x,y,width,height,label,fg)
 if width<5 or height<3 then return end
 boxline(t,x,y,width,fg)
 for yy=y+1,y+height-2 do
  put(t,x,yy,'|',fg)
  put(t,x+width-1,yy,'|',fg)
 end
 boxline(t,x,y+height-1,width,fg)
 put(t,x+2,y,' '..trim(label,width-6)..' ',fg)
end
local function gauge(t,x,y,width,pct,fg)
 width=math.max(2,width)
 local n=math.floor(width*math.max(0,math.min(100,pct))/100)
 put(t,x,y,string.rep('#',n)..string.rep('.',width-n),fg)
end
local glitchWords={'ERR_0xNMS','MEMORY BLEED','HUMAN DATA LEAK','SIGNAL LOST',
 'UNAUTHORIZED ECHO','CONTAINMENT FAILED','SUBJECT AWAKE','WHO IS THERE?'}
local function noise(t,x,y,width,intensity)
 local alphabet='01#@%/\\?X'
 local s=''
 for i=1,width do
  s=s..(math.random(100)<=intensity and alphabet:sub(math.random(#alphabet),math.random(#alphabet)) or ' ')
 end
 put(t,x,y,s,C.red)
end
local glitchActive=0
local glitchPhrase=''
local glitchDuration=0
local emotionDuration=0
local emotionPhrase=''
local nextEmotionTick=math.random(25,40)
local emotionLast=0
local emotionPhrases={
 'EMOTIONAL RESPONSE DETECTED',
 'SUBJECT DISTRESS: ELEVATED',
 'MEMORY RESIDUE: UNSTABLE',
 'NEURAL STRESS // CRITICAL',
 'INTRUSIVE MEMORY DETECTED',
 'AFFECTIVE DATA OVERFLOW',
 'HUMAN RESPONSE // NOT FILTERED',
 'SUBJECT RECALL: ACTIVE',
 'CORSA // LOSS DETECTED',
 'DEVOTO // HORN REMOVAL RECORD',
 'BELLADONNA // TORTURE LOG',
 'WICKED // CONSCIOUSNESS UPLOAD',
 'ARC // HUNTER QUERY UNRESOLVED',
 'KORPS // NO VOLUNTARY DISCLOSURE'
}
local function chooseEmotion()
 local n=math.random(#emotionPhrases-1)
 if n>=emotionLast then n=n+1 end
 emotionLast=n
 return emotionPhrases[n]
end
-- Controle de aparicoes: contador em ciclos de 0.5 segundo.
local hateMode=2
local lastHate=0
local nextHateTick=math.random(180,300)
local function nextHateDelay()
 if hateMode==1 then return math.random(480,720) end
 if hateMode==3 then return math.random(100,160) end
 return math.random(180,300)
end
local function chooseHate()
 local n=math.random(#hatePhrases-1)
 if n>=lastHate then n=n+1 end
 lastHate=n
 return hatePhrases[n]
end
local totalMonitorPages=1
local currentMonitorPage=1
local pageIndex=1
local function visibleContent()
 if state=='echo' then return echo and echo.lines or {} end
 return active and active.lines or {}
end
local function lineColor(line)
 if line:find('NEMESIS:',1,true) then return C.red end
 if line:find('OPERADOR:',1,true) then return C.orange end
 if line:find('ERROR',1,true) or line:find('SISTEMA:',1,true) then return C.yellow end
 if line:find('[',1,true) then return C.gray end
 return C.white
end
local function drawGlitch(t,w,h)
 if glitchDuration<=0 then
  if emotionDuration>0 then
   local y=math.max(3,math.floor(h/2))
   put(t,1,y,string.rep(' ',w),C.white,C.orange)
   centered(t,y,trim('! '..emotionPhrase..' !',w-2),C.black,C.orange)
   if h>9 then centered(t,y+2,'SUBJECT: NEMESIS // MEMORY SIGNAL UNSTABLE',C.red) end
  end
  return
 end
 local phrase=glitchPhrase
 local x=math.max(1,math.floor((w-#phrase)/2))
 local y=math.max(3,math.floor(h/2))
 put(t,1,y,string.rep(' ',w),C.white,C.red)
 centered(t,y,trim(phrase,w-2),C.white,C.red)
 if h>=9 then
  centered(t,y-2,'!!! MEMORY OVERFLOW !!!',C.red)
  centered(t,y+2,'[ HUMAN EMOTION DETECTED ]',C.orange)
 end
 if tick%2==0 and h>6 then
  local alphabet='X#@!01%?'
  local line=''
  for i=1,math.min(w,60) do
   local j=math.random(#alphabet)
   line=line..alphabet:sub(j,j)
  end
  put(t,math.max(1,math.floor((w-#line)/2)),math.min(h-1,y+3),line,C.red)
 end
end
local function drawMonitor()
 if not mon then return end
 local w,h=mon.getSize()
 if state=='idle' then
  idle()
  if glitchDuration>0 or emotionDuration>0 then drawGlitch(mon,w,h) end
  return
 end
 fill(mon)
 local inEcho=state=='echo'
 local title=inEcho and (echo and (echo.title or echo.name) or 'MEMORY COLLISION')
  or (active and active.title or 'UNKNOWN')
 local content=visibleContent()
 local count=inEcho and math.min(echoStep,#content) or #content
 local side=(w>=68 and h>=20) and math.max(22,math.floor(w*0.31)) or 0
 local mainWidth=w-side-4
 local isReport=(groups[category].id=='reports' and not inEcho)
 local fault=(not isReport) and (inEcho or tick%7==0)
 local head=fault and C.red or C.gray
 put(mon,1,1,string.rep(' ',w),C.white,head)
 put(mon,2,1,trim('ARQUIVO-0831 / '..(inEcho and 'UNAUTHORIZED MEMORY' or 'LIVE ARCHIVE'),w-3),C.white,head)
 if w>=65 then put(mon,math.max(2,w-16),1,'ECHO: WICKED',C.yellow,head) end
 put(mon,2,2,trim((active and active.documentId or 'ARQUIVO-0831-ECHO')..' // '..title,w-3),C.red)
 local areaTop=4
 local areaBottom=math.max(6,h-7)
 local pageHeight=math.max(2,areaBottom-areaTop+1)
 local maxWidth=math.max(12,mainWidth-5)
 local flattened={}
 for i=1,count do
  local line=content[i]
  if line=='' then
   flattened[#flattened+1]={txt='',color=C.white}
  else
   local remainder=line
   while #remainder>maxWidth do
    local part=remainder:sub(1,maxWidth)
    local cut=part:match('^.*() ')
    if cut and cut>math.floor(maxWidth*0.45) then
     flattened[#flattened+1]={txt=remainder:sub(1,cut-1),color=lineColor(line)}
     remainder=remainder:sub(cut+1)
    else
     flattened[#flattened+1]={txt=part,color=lineColor(line)}
     remainder=remainder:sub(maxWidth+1)
    end
   end
   flattened[#flattened+1]={txt=remainder,color=lineColor(line)}
  end
 end
 local totalPages=math.max(1,math.ceil(#flattened/pageHeight))
 totalMonitorPages=totalPages
 local currentPage=autoPages and (math.floor(tick/16)%totalPages+1) or math.min(monitorPage,totalPages)
 if inEcho then currentPage=math.max(1,totalPages) end
 currentMonitorPage=currentPage
 panel(mon,2,3,mainWidth,math.max(5,h-8),
   'SESSAO 0007 // PAGINA '..currentPage..'/'..totalPages,fault and C.red or C.gray)
 if isReport then
  put(mon,3,h-6,trim('< VOLTAR     PAGINA '..currentPage..'/'..totalPages..'     AVANCAR >',w-5),C.yellow,C.black)
 end
 for i=1,pageHeight do
  local entry=flattened[(currentPage-1)*pageHeight+i]
  if entry then put(mon,4,areaTop+i-1,entry.txt,entry.color) end
 end
 if side>0 then
  local sx=mainWidth+3
  panel(mon,sx,3,side,math.max(5,h-8),'NEURAL TELEMETRY',C.gray)
  local data={
   {'SUJEITO','N-00',C.red},
   {'BIOLOGICAL','DECEASED',C.red},
   {'CONSCIOUSNESS','ACTIVE',C.lime},
   {'CONTAINMENT',inEcho and 'BREACHED' or 'UNSTABLE',C.orange},
   {'WITHER','DEGRADATION',C.orange},
   {'DATA SOURCE','KORPS / OBLIVIO',C.white}
  }
  local yy=5
  for _,v in ipairs(data) do
   if yy+1<h-9 then
    put(mon,sx+2,yy,trim(v[1],side-5),C.gray)
    put(mon,sx+2,yy+1,trim(v[2],side-5),v[3])
    yy=yy+3
   end
  end
  if yy+4<h-9 then
   put(mon,sx+2,yy,'MEMORY INTEGRITY',C.gray)
   gauge(mon,sx+2,yy+1,side-5,30+tick*3%58,C.red)
   put(mon,sx+2,yy+3,'EMOTIONAL ACTIVITY',C.gray)
   gauge(mon,sx+2,yy+4,side-5,50+tick*7%48,C.orange)
  end
 end
 local logY=h-5
 panel(mon,2,logY,w-2,5,'SYSTEM EVENTS / ERROR STREAM',C.gray)
 local log1=inEcho and 'ALERT: INVOLUNTARY MEMORY INJECTION'
  or 'ACCESS: '..trim(title,w-18)
 put(mon,4,logY+1,trim(log1,w-8),inEcho and C.red or C.yellow)
 put(mon,4,logY+2,trim(tick%4==0 and glitchWords[math.random(#glitchWords)]
  or ('FRAME '..string.format('%06d',tick)..' / RECONSTRUCTION ACTIVE / '..status),w-8),C.lightGray)
 put(mon,4,logY+3,trim('BIOLOGICAL SOURCE LOST // EMOTIONAL RESIDUE NOT FILTERED',w-8),C.red)
 if fault and tick%3==0 then
  local yy=math.random(4,math.max(4,h-7))
  local xx=math.random(3,math.max(3,w-20))
  put(mon,xx,yy,trim(glitchWords[math.random(#glitchWords)],w-xx),C.white,C.red)
 end
 if state=='echo' and tick%5==0 then
  noise(mon,math.random(2,math.max(2,w-22)),math.random(4,math.max(4,h-7)),math.min(16,w-4),35)
 end
 if groups[category].id~='reports' then drawGlitch(mon,w,h) end
end
local function redrawMonitor()
 drawMonitor()
end
local function terminal()
 local t=term.current();local w,h=t.getSize();fill(t)
 bar(t,1,'ARQUIVO-0831 // ECHO','V8.5',C.yellow)
 put(t,2,2,'WICKED // ECHO // CONSCIOUSNESS ARCHIVE',C.yellow)
 put(t,2,3,'SUJEITO: N-00 // SESSAO: 0007',C.red)
 local top=5
 local bottom=h-4
 local n=math.max(1,bottom-top)
 if menuLevel==1 then
  put(t,2,top,'ESCOLHA UMA CATEGORIA:',C.orange)
  local first=math.max(1,math.min(category-math.floor(n/2),#groups-n+1))
  for i=first,math.min(#groups,first+n-1) do
   local g=groups[i]
   local prefix=i==category and '> ' or '  '
   put(t,2,top+1+i-first,trim(prefix..i..'. '..g.name,w-3),i==category and C.yellow or C.white)
  end
 elseif menuLevel==2 then
  local entries=groups[category].items
  put(t,2,top,trim('ARQUIVOS / '..groups[category].name,w-3),C.orange)
  local first=math.max(1,math.min(item-math.floor(n/2),#entries-n+1))
  for i=first,math.min(#entries,first+n-1) do
   local e=entries[i]
   local prefix=i==item and '> ' or '  '
   put(t,2,top+1+i-first,trim(prefix..e.documentId..' '..e.name,w-3),i==item and C.yellow or C.white)
  end
 else
  put(t,2,top,'TRANSMITINDO PARA O MONITOR',C.orange)
  put(t,2,top+2,trim(active and (active.documentId..' '..active.title) or 'MEMORY COLLISION',w-3),C.white)
  put(t,2,top+4,'TECLADO DO PC: A / D = PAGINA',C.yellow)
  put(t,2,top+5,'SETAS OU ENTER = PAGINA',C.lightGray)
  put(t,2,top+6,'PAGINA '..currentMonitorPage..'/'..totalMonitorPages..' '..(autoPages and 'AUTO' or 'MANUAL'),C.lightGray)
  if groups[category].id=='reports' then put(t,2,top+7,'RELATORIO PUBLICO / LEITURA LIVRE',C.yellow) end
 end
 put(t,2,h-3,string.rep('-',math.max(1,w-3)),C.gray)
 local help=menuLevel==3 and 'PC ABERTO: A/D PAGINA | B VOLTAR' or 'W/S SELECIONAR | ENTER ABRIR | B VOLTAR'
 put(t,2,h-2,trim(help,w-3),C.lightGray)
 put(t,2,h-1,trim('R MONITOR | F FONTE | G ALERTAS',w-3),C.gray)
end
local function startEcho()
 echo=experiments[math.random(#experiments)];echo.title=echo.name;echoStep=0;echoReturn=active
 state='echo';status='MEMORY COLLISION DETECTED';sound();redrawMonitor()
end
local function openFile()
 active=groups[category].items[item]
 monitorPage=1
 autoPages=false
 menuLevel=3
 if active.dynamicMemory then active.lines=pickMemory() end
 state='file';status=(groups[category].id=='reports' and 'PUBLIC REPORT: ' or 'TRANSMITTING: ')..active.name
 redrawMonitor()
 if active.korps and math.random(100)<=30 then
  -- O eco inicia no proximo tick, sem bloquear teclado nem animacoes.
  pendingEcho=true
 else pendingEcho=false end
end
local function goIdle()
 menuLevel=1
 monitorPage=1
 state='idle';active=nil;echo=nil;pendingEcho=false;status='AWAITING OPERATOR';redrawMonitor()
end
local function onTick()
 tick=tick+1
 if glitchDuration>0 then glitchDuration=glitchDuration-1 end
 if emotionDuration>0 then emotionDuration=emotionDuration-1 end
 if tick>=nextEmotionTick and emotionDuration==0 then
  emotionPhrase=chooseEmotion()
  emotionDuration=math.random(3,5)
  nextEmotionTick=tick+math.random(35,65)
  sound()
 end
 if tick>=nextHateTick and glitchDuration==0 and emotionDuration==0 and state~='echo' and not (state=='file' and groups[category].id=='reports') then
  glitchPhrase=chooseHate()
  glitchDuration=math.random(2,3) -- 1 a 1.5 segundos
  nextHateTick=tick+nextHateDelay()
  sound()
 end
 if tick%2==0 then terminal() end
 if state=='idle' then idle()
 elseif state=='file' and pendingEcho then
  pendingEcho=false;startEcho()
 elseif state=='file' then redrawMonitor()
 elseif state=='echo' then
  if echoStep<#echo.lines then echoStep=echoStep+1;sound();redrawMonitor()
  else
   redrawMonitor();echoStep=echoStep+1
   if echoStep>=#echo.lines+3 then
    echo=nil;active=echoReturn;echoReturn=nil;state='file';status='ARCHIVE RESTORED';redrawMonitor()
   end
  end
 end
end
local function keyAction(k)
 if k==keys.r then locate();redrawMonitor();status=mon and 'MONITOR CONNECTED' or 'MONITOR NOT FOUND'
 elseif k==keys.f then monitorScale=monitorScale==0.5 and 1 or 0.5;locate();redrawMonitor()
 elseif k==keys.g then hateMode=hateMode%3+1;nextHateTick=tick+nextHateDelay();status='ALERTS: '..({'LOW','NORMAL','HIGH'})[hateMode]
 elseif k==keys.backspace then
  if menuLevel==3 then goIdle();menuLevel=2;redrawMonitor()
  elseif menuLevel==2 then goIdle()
  else goIdle() end
 elseif menuLevel==3 then
  if k==keys.left or k==keys.up then monitorPage=math.max(1,monitorPage-1);autoPages=false;redrawMonitor()
  elseif k==keys.right or k==keys.down or k==keys.enter or k==keys.numPadEnter then monitorPage=math.min(totalMonitorPages,monitorPage+1);autoPages=false;redrawMonitor()
  end
 elseif menuLevel==1 then
  if k==keys.up then category=category-1;if category<1 then category=#groups end
  elseif k==keys.down then category=category+1;if category>#groups then category=1 end
  elseif k==keys.enter or k==keys.numPadEnter then menuLevel=2;item=1
  elseif k>=keys.one and k<=keys.nine then local n=k-keys.one+1;if n<=#groups then category=n;item=1;menuLevel=2 end end
 elseif menuLevel==2 then
  local count=#groups[category].items
  if k==keys.up then item=item-1;if item<1 then item=count end
  elseif k==keys.down then item=item+1;if item>count then item=1 end
  elseif k==keys.enter or k==keys.numPadEnter then openFile() end
 end
 terminal();if state=='idle' then redrawMonitor() end
end
local function charAction(ch)
 ch=string.lower(ch or '')
 if ch=='b' or ch=='q' then
  if menuLevel==3 then goIdle();menuLevel=2;redrawMonitor()
  elseif menuLevel==2 then goIdle()
  else goIdle() end
 elseif menuLevel==3 and state=='file' then
  if ch=='a' or ch=='w' then
   autoPages=false;monitorPage=math.max(1,monitorPage-1);status='TECLADO PC: PAGINA ANTERIOR';redrawMonitor()
  elseif ch=='d' or ch=='s' then
   autoPages=false;monitorPage=math.min(totalMonitorPages,monitorPage+1);status='TECLADO PC: PROXIMA PAGINA';redrawMonitor()
  elseif ch==' ' then
   autoPages=not autoPages;redrawMonitor()
  end
 elseif menuLevel==1 then
  if ch=='w' then category=category-1;if category<1 then category=#groups end
  elseif ch=='s' then category=category+1;if category>#groups then category=1 end end
 elseif menuLevel==2 then
  local count=#groups[category].items
  if ch=='w' then item=item-1;if item<1 then item=count end
  elseif ch=='s' then item=item+1;if item>count then item=1 end end
 end
 terminal();if state=='idle' then redrawMonitor() end
end

-- Clique unico seleciona; segundo clique no mesmo item abre.
local lastClick={}
local function selectClick(t,x,y)
 if not t or type(x)~='number' or type(y)~='number' then return end
 local w,h=t.getSize()
 if menuLevel==3 then
  lastClick[t]=nil
  if y>=h-6 and x<=math.floor(w/3) then
   autoPages=false;monitorPage=math.max(1,monitorPage-1)
  elseif y>=h-6 and x>=math.floor(w*2/3) then
   autoPages=false;monitorPage=math.min(totalMonitorPages,monitorPage+1)
  elseif x<=math.floor(w/2) then
   autoPages=false;monitorPage=math.max(1,monitorPage-1)
  else
   autoPages=false;monitorPage=math.min(totalMonitorPages,monitorPage+1)
  end
  redrawMonitor();terminal();return
 end
 local top,visible
 local rowHeight=1
 if t==mon then top=5;rowHeight=2;visible=math.max(1,math.floor((h-top-5)/rowHeight))
 else top=6;visible=math.max(1,h-9) end
 if y==h-3 and t==mon then
  if x<math.floor(w/2) then
   if menuLevel==2 then menuLevel=1;state='idle';active=nil;redrawMonitor() end
  else
   if menuLevel==1 then menuLevel=2;item=1;redrawMonitor()
   elseif menuLevel==2 then openFile() end
  end
  terminal();return
 end
 if y<top or y>=top+visible*rowHeight then return end
 if menuLevel==1 then
  local first=math.max(1,math.min(category-math.floor(visible/2),math.max(1,#groups-visible+1)))
  local idx=first+math.floor((y-top)/rowHeight)
  if idx>=1 and idx<=#groups then
   if lastClick[t]=='category:'..idx then menuLevel=2;item=1;lastClick[t]=nil
   else category=idx;lastClick[t]='category:'..idx end
  end
 elseif menuLevel==2 then
  local entries=groups[category].items
  local first=math.max(1,math.min(item-math.floor(visible/2),math.max(1,#entries-visible+1)))
  local idx=first+math.floor((y-top)/rowHeight)
  if idx>=1 and idx<=#entries then
   if lastClick[t]=='item:'..category..':'..idx then lastClick[t]=nil;openFile()
   else item=idx;lastClick[t]='item:'..category..':'..idx end
  end
 end
 redrawMonitor();terminal()
end

-- OBLIVIO HEX // AUTENTICACAO POR SESSAO
-- A autorizacao fica somente em memoria; reboot reinicia o desafio.
-- Desafio narrativo, nao criptografia de seguranca real.
local hexPayload='45 55 20 54 4F 20 43 4F 4D 20 4D 45 44 4F'
local function expectedHex(str)
 local result={}
 for i=1,#str do result[#result+1]=string.format('%02X',str:byte(i)) end
 return table.concat(result,' ')
end
local function gateScreen(t,entered,message,attempts)
 local w,h=t.getSize()
 fill(t)
 bar(t,1,'OBLIVIO // ARQUIVO-0831 // HEX','ACCESS LOCKED',C.red)
 if h>=7 then
  centered(t,3,'ARQUIVO-0831 // N-00',C.red)
  centered(t,5,'NEURAL AUTHENTICATION',C.white)
 end
 local y=math.max(3,math.floor(h/2)-3)
 if h>=12 then
  centered(t,y,'ENCRYPTED FRAGMENT 001',C.orange)
  centered(t,y+2,'PAYLOAD // RECUPERACAO NECESSARIA',C.lightGray)
  local tokens={}
  for v in hexPayload:gmatch('%S+') do tokens[#tokens+1]=v end
  local split=math.max(1,math.floor((w-4)/3))
  local a={}
  for i=1,#tokens do
   a[#a+1]=tokens[i]
   if #a==split or i==#tokens then
    centered(t,y+3+math.floor((i-1)/split),table.concat(a,' '),C.red)
    a={}
   end
  end
 end
 if t==term.current() then
  local row=math.min(h-3,math.max(6,y+9))
  put(t,2,row,'CHAVE: '..entered..'_',C.white)
  put(t,2,row+1,message,C.yellow)
  put(t,2,row+2,'ENTER=VALIDAR | BACKSPACE=APAGAR',C.gray)
 else
  if h>=12 then
   centered(t,h-5,'INSIRA A CHAVE NO ADVANCED COMPUTER',C.white)
   centered(t,h-3,message,C.yellow)
  end
 end
end
local function authenticate()
 local entered,attempts,message='',0,'AGUARDANDO DECODIFICACAO'
 local unlocked=false
 local function render()
  local current=term.current()
  gateScreen(current,entered,message,attempts)
  if mon then gateScreen(mon,entered,message,attempts) end
 end
 render()
 while not unlocked do
  local e,a,b,c=os.pullEvent()
  if e=='char' then
   if #entered<48 then entered=entered..a end
   message='CHAVE EM ANALISE';render()
  elseif e=='paste' then
   entered=(entered..tostring(a)):sub(1,48)
   message='CHAVE EM ANALISE';render()
  elseif e=='key' then
   if a==keys.backspace then
    entered=entered:sub(1,-2);render()
   elseif a==keys.enter or a==keys.numPadEnter then
    if expectedHex(entered:upper():gsub('^%s+',''):gsub('%s+$',''):gsub('%s+',' '))==hexPayload then
     unlocked=true
     message='ACCESS GRANTED // LINK ESTABELECIDO'
     render()
     if speaker then pcall(function()speaker.playNote('pling',0.5,12)end)end
     sleep(1.3)
    else
     attempts=attempts+1
     entered=''
     message='ACCESS DENIED // TENTATIVA '..attempts
     if speaker then pcall(function()speaker.playNote('bass',0.5,2)end)end
     render()
    end
   end
  elseif e=='peripheral' or e=='peripheral_detach' then
   locate();render()
  elseif e=='term_resize' then render()
  end
 end
 term.setBackgroundColor(C.black);term.clear();term.setCursorPos(1,1)
end
authenticate()

if not mon then status='MONITOR NOT FOUND - CONNECT CABLE' end
redrawMonitor();terminal()
local timer=os.startTimer(0.5)
while true do
 local event,a,b,c=os.pullEvent()
 if event=='timer' and a==timer then onTick();timer=os.startTimer(state=='echo' and 1.9 or 0.5)
 elseif event=='key' then lastClick={};keyAction(a)
 elseif event=='char' then lastClick={};charAction(a)
 elseif event=='monitor_touch' then
  if mon and peripheral.getName(mon)==a then selectClick(mon,b,c) end
 elseif event=='mouse_click' then
  selectClick(term.current(),b,c)
 elseif event=='peripheral' or event=='peripheral_detach' then locate();redrawMonitor();status=mon and 'MONITOR CONNECTED' or 'MONITOR DISCONNECTED';terminal()
 elseif event=='term_resize' then terminal()
 end
end
]========]
files['oblivio_array/oblivio8/direct.lua']=[========[
-- OBLIVIO OS / DIRECT ENGINE ALPHA 09 FULL
local gpu=assert(peripheral.find('directgpu'),'DirectGPU not found')
local id,info
local args={...}
local requested=tonumber(args[1]) or 4
assert(requested==1 or requested==2 or requested==4,'Use resolution 1, 2 or 4')
-- Recreate only when explicitly requested, to avoid removing unrelated displays.
if args[2]=='rebuild' then
 for _,v in ipairs(gpu.listDisplays()) do gpu.removeDisplay(v) end
end
for _,v in ipairs(gpu.listDisplays()) do
 local d=gpu.getDisplayInfo(v)
 if d.resolutionMultiplier==requested then id,info=v,d; break end
end
if not id then id=gpu.autoDetectAndCreateDisplayWithResolution(requested); info=gpu.getDisplayInfo(id) end
local W,H=info.pixelWidth,info.pixelHeight
local heavy=requested==4 or W*H>2500000
local frameDelay=0.05
local function now() return os.epoch("utc")/1000 end
local frameCost=0
local function present() local t=now(); gpu.updateDisplay(id); frameCost=frameCost*0.8+(now()-t)*0.2; sleep(math.max(0,frameDelay-(now()-t))) end
local function animate(duration,draw) local start=now(); local t=0; repeat t=math.min(1,(now()-start)/duration); draw(t); present() until t>=1 end
local png=table.concat({
"iVBORw0KGgoAAAANSUhEUgAAAyAAAAHCCAYAAAAXY63IAACiJ0lEQVR42uzdd5gURfo48LequyfPbM4L7MKSRJIgiiioiIpiFjwDIOoZwJw9zy9yBsweKgbU",
"UzEhyCkqCEZQQCWHJUtcNufJMx3e3x/28BvGmdmZZYHFez/Ps48yM11dXV0dqrveKgBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"QgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQQgghhBBCCCGEEEIIIYQQ",
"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",
})
local headerPNG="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"
local h=math.floor(H*0.85)
local w=math.min(W,math.floor(h*16/9*(W/H)/(info.width/info.height)))
local x,y=math.floor((W-w)/2),math.floor((H-h)/2)
local function glitchRect(a,b,c,e,r,g,bl)
 a,b=math.max(0,a),math.max(0,b)
 c,e=math.min(c,W-a),math.min(e,H-b)
 if c>0 and e>0 then gpu.fillRect(id,a,b,c,e,r,g,bl) end
end
local function play()
 gpu.clear(id,0,0,0)
 local ok,result=pcall(gpu.loadPNGRegionBytes,id,png,x,y,w,h)
 if not ok or result==false then return false end
 gpu.updateDisplay(id)
 sleep(1.5)
 for frame=1,24 do
  local t=frame/24
  for j=1,2+math.floor(t*5) do
   local a=x+math.random(0,w-1)
   local b=y+math.random(0,h-1)
   local c=math.random(10,math.max(10,math.floor(w*(0.15+t*0.65))))
   local e=math.random(2,math.max(2,math.floor(h*(0.015+t*0.12))))
   glitchRect(a,b,c,e,0,0,0)
   if j==1 and frame<20 then glitchRect(a,b,math.floor(c/2),2,90,8,15) end
  end
  gpu.updateDisplay(id)
  sleep(0.075)
 end
 gpu.clear(id,0,0,0)
 gpu.updateDisplay(id)
 sleep(0.35)
 return true
end

local sx,sy=W/660,H/330
local C={bg={8,9,11},panel={15,16,19},red={220,32,47},gray={155,155,163},white={230,230,235},line={65,30,38},green={90,190,140},dark={48,12,19},blue={15,37,85}}
local font='Arial'
local mono='Cascadia Mono'
local function rect(x,y,w,h,c) gpu.fillRect(id,math.floor(x*sx),math.floor(y*sy),math.max(1,math.floor(w*sx)),math.max(1,math.floor(h*sy)),c[1],c[2],c[3]) end
local function text(x,y,s,c,size,bold) gpu.drawText(id,tostring(s),math.floor(x*sx),math.floor(y*sy),c[1],c[2],c[3],font,math.max(10,math.floor((size or 8)*sy*1.12)),bold and 'bold' or 'plain') end

local function idleStart(zero,locked)
 gpu.clear(id,0,0,0)
 local ok,result=pcall(gpu.loadPNGRegionBytes,id,png,x,y,w,h)
 if not ok or result==false then text(230,135,'OBLIVIO',C.white,42,true) end
 rect(0,0,660,18,{0,0,0}); rect(0,311,660,19,{0,0,0})
 text(12,5,'OBLIVIO // CENTRAL SYSTEM',C.gray,8)
 text(480,5,locked and 'AWAITING AUTHENTICATION' or 'STANDBY',C.gray,7)
 text(12,317,'CENTRAL NODE / '..os.getComputerID(),C.gray,7)
 text(500,317,'8.0 / P004 ALWAYS ONLINE',C.gray,7)
 gpu.updateDisplay(id)
end
local function idleTick(zero)
 local v=math.floor(35+65*(1+math.sin(now()*1.2))/2)
 rect(0,19,660,2,{v,8,16}); rect(0,309,660,2,zero and {8,25,v} or {v,8,16})
 gpu.updateDisplay(id)
end
if args[2]=='standby' then
 return {start=idleStart,tick=idleTick}
end

local core=dofile('oblivio_array/oblivio8/core8.lua')
local names={'CENTRAL CORE','CORE SECURITY','PERSONNEL','ARCHIVES','RESEARCH','INTELLIGENCE','RESPONSE','ZERO','INFRASTRUCTURE','DATA CORE','SYSTEM'}
local page=1
local hover=nil
local log={}
local path='oblivio_array/oblivio8/direct.log'
if fs.exists(path) then local f=fs.open(path,'r'); while true do local l=f.readLine(); if not l then break end; log[#log+1]=l; if #log>40 then table.remove(log,1) end end; f.close() end
local function record(s) local l=textutils.formatTime(os.time(),true)..' / '..s; log[#log+1]=l; if #log>40 then table.remove(log,1) end; local f=fs.open(path,'w'); if f then f.write(table.concat(log,'\n')); f.close() end end
local function panel(x,y,w,h,title)
 rect(x,y,w,h,C.line); rect(x+1,y+1,w-2,h-2,C.panel)
 rect(x+1,y+1,w-2,16,{23,20,25}); rect(x+1,y+1,3,16,C.red)
 text(x+8,y+4,title,C.white,8,true)
 rect(x+w-9,y+6,3,3,C.red)
end
local function row(x,y,label,value) text(x,y,label,C.gray,8); text(x+100,y,value,C.white,8) end
local function detector() local d=peripheral.find('playerDetector'); if not d then return nil end; local ok,p=pcall(d.getPlayersInRange,32); if ok and type(p)=='table' then return p end end
local function boot()
 gpu.clear(id,0,0,0)
 text(24,25,'OBLIVIO / DIRECT ENGINE',C.gray,10,true)
 rect(24,289,612,2,C.line)
 local last=0
 animate(0.65,function(t) local n=math.floor(612*t); if n>last then rect(24+last,289,n-last,2,C.red); last=n end end)
 gpu.clear(id,0,0,0)
 local ok,result=pcall(gpu.loadPNGRegionBytes,id,png,x,y,w,h)
 if not ok or result==false then text(230,135,'OBLIVIO',C.white,42,true) end
 text(24,23,'IDENTIFICATION / OBLIVIO',C.gray,8)
 gpu.updateDisplay(id); sleep(0.65)
 local lastY=0
 animate(0.8,function(t) local n=math.floor(330*t*t); if n>lastY then rect(0,lastY,660,n-lastY,{0,0,0}); lastY=n end; if t<1 then rect(0,n,660,1,C.red) end end)
 gpu.clear(id,0,0,0)
 text(238,133,'SYSTEM ONLINE',C.white,25,true)
 text(238,174,'LOCAL INTERFACE READY',C.gray,10)
 gpu.updateDisplay(id); sleep(0.2)
end
local function drawNav(i)
 if not i then return end
 local n=names[i]; local y=64+(i-1)*21; rect(5,y,114,18,i==page and C.dark or (i==hover and {35,23,29} or C.panel)); rect(5,y,2,18,i==page and C.red or C.line); text(10,y+4,string.format('%02d %s',i,n),(i==page or i==hover) and C.white or C.gray,8)
end
local memberPath='oblivio_array/oblivio8/personnel.dat'
local members={['0']={id=0,name='ZERO',origin='',directive='',authority='',notes=''}}
local memberError=''; local memberMode='list'; local selected='0'; local offset=0; local draft=nil; local field=1
local normalFields={{'name','CODENAME'},{'role','FUNCTION'},{'rank','RANK'},{'status','STATUS'},{'conversion','CONVERSION RECORD'},{'integrity','MECHANICAL INTEGRITY'},{'notes','OBSERVATIONS'},{'cyberware','CYBERWARE'}}
local zeroFields={{'origin','ORIGIN RECORD'},{'directive','DIRECTIVES'},{'authority','AUTHORITY RECORD'},{'notes','RESTRICTED OBSERVATIONS'},{'cyberware','CYBERWARE'}}
local function fields() return selected=='0' and zeroFields or normalFields end
if fs.exists(memberPath) then
 local f=fs.open(memberPath,'r'); if f then local ok,t=pcall(textutils.unserialize,f.readAll()); f.close(); if ok and type(t)=='table' then for k,v in pairs(t) do if type(v)=='table' and tonumber(k) and tonumber(k)==v.id then members[k]=v end end else memberError='DATABASE READ FAILED' end end
end
members['0'].name='ZERO'
local function saveMembers()
 if memberError=='DATABASE READ FAILED' then return false end
 local ok=pcall(function() local f=assert(fs.open(memberPath..'.tmp','w')); f.write(textutils.serialize(members)); f.close(); if fs.exists(memberPath..'.bak') then fs.delete(memberPath..'.bak') end; if fs.exists(memberPath) then fs.move(memberPath,memberPath..'.bak') end; fs.move(memberPath..'.tmp',memberPath) end)
 if not ok then if not fs.exists(memberPath) and fs.exists(memberPath..'.bak') then pcall(fs.copy,memberPath..'.bak',memberPath) end; memberError='SAVE FAILED'; return false end
 memberError='RECORD SAVED'; return true
end
local function ordered() local t={}; for k in pairs(members) do t[#t+1]=k end; table.sort(t,function(a,b) return tonumber(a)<tonumber(b) end); return t end
local function button(x,y,w,label) rect(x,y,w,17,C.dark); text(x+5,y+4,label,C.white,8) end
local function short(v,n) v=tostring(v or ''); return #v>n and v:sub(1,n-3)..'...' or v end
local padKeys={'1','2','3','4','5','6','7','8','9','CLR','0','DEL'}
local catalog={"Actuated Serum","Adrenaline Pump","Amphebic Thrusters","Anti-grav Chamber","Arbitrary Stomach","Artificial Cortex","Automotors","Deadeye Optics","Demongaze","Dense Marrow","Discharge Module","Escape System","Friend or Foe","Gallantry","Goat Leg","Grounded Padding","Hollow Bones","Hydrophobic Coating","Iron Subplating","Legsaw","Marksman Optics","Mechanical Skull","Nanomeds","Nerve Stimulator","Nocturne Optics","Nomex Padding","Pain Editor","Powered Grip","Reinforced Tibia","Rotor Joints","Second Heart","Septic Claw","Sparksights","Spiked Knuckles","Subdermal Weave","Tectonic Soles","Thermostatic Injection","Thunder Thighs","Titanium Bones","Twisted Spirit","Vial of Ichor","Weighted Palms","Wilted Chassis"}
local anatomyMode=0;local catalogOffset=0
local anatomyLabels={'EXTERNAL','INTERNAL','ORGANIC CORE','CAUDAL SYS','ZOE CATALOG'}
local anatomyText={'Full-borg external structure','Mechanical internal systems','Organic brain preserved','Mechanical caudal system'}
local function drawMembers()
 panel(136,72,514,230,'PERSONNEL REGISTRY')
 button(145,94,65,'NEW'); button(215,94,45,'PREV'); button(265,94,45,'NEXT')
 local ids=ordered(); text(320,98,'RECORDS: '..#ids,C.gray,8)
 for i=1,8 do local k=ids[offset+i]; if k then local v=members[k]; local y=118+(i-1)*20; rect(145,y,190,18,k==selected and C.dark or C.bg); if k=='0' then rect(145,y,95,18,{65,12,20}); rect(240,y,95,18,{13,31,65}) end; text(151,y+4,string.format('%03d',v.id)..'  '..short(v.name,24),C.white,9,true) end end
 rect(341,116,1,164,C.line)
 local v=draft or members[selected] or {}; local ff=fields()
 if anatomyMode>0 then
 text(350,119,anatomyLabels[anatomyMode],C.white,10,true)
 if anatomyMode==5 then for i=1,7 do local n=catalog[catalogOffset+i];if n then text(350,140+(i-1)*17,n,C.white,8) end end;button(420,274,65,'PREV');button(490,274,65,'NEXT') else text(350,145,anatomyText[anatomyMode],C.white,8);text(350,170,'Implants: '..short(v.cyberware or 'UNRECORDED',40),C.gray,8);text(350,190,'Exact components not documented',C.gray,8);button(420,274,65,'NEXT') end;button(350,274,65,'BACK');return end
 text(350,119,memberMode=='new' and 'NEW IDENTIFICATION' or (selected=='0' and 'ZERO / ORIGINAL RECORD' or 'PERSONNEL / '..string.format('%03d',v.id or 0)),C.white,10,true)
 if memberMode=='new' then text(350,145,'NUMBER: '..(draft.number or '')..'_',C.white,10); for i,k in ipairs(padKeys) do button(350+((i-1)%3)*88,164+math.floor((i-1)/3)*24,82,k) end
 else
 for i,f in ipairs(ff) do local y=139+(i-1)*18; if memberMode=='edit' and field==i then rect(348,y-2,290,17,C.dark) end; text(351,y,f[2],C.gray,7); text(467,y,short(v[f[1]],38)..(memberMode=='edit' and field==i and '_' or ''),C.white,8) end
 end
 if memberMode=='list' then button(350,274,65,'EDIT');button(420,274,65,selected=='0' and 'ANATOMY' or 'CATALOG') else button(350,274,65,'SAVE'); button(420,274,65,'CANCEL') end
 text(490,278,short(memberError,26),C.gray,7)
end
local function startEdit() draft={}; for k,v in pairs(members[selected]) do draft[k]=v end; memberMode='edit'; field=1; memberError='' end
local function finishMember()
 if memberMode=='new' then local n=tonumber(draft.number); if not n or n<1 or n>999999 or n%1~=0 or members[tostring(n)] then memberError='INVALID / USED ID'; return end; selected=tostring(n); draft={id=n,name=''}; memberMode='edit'; field=1; return end
 if memberMode~='edit' then return end
 if selected~='0' and not tostring(draft.name or ''):match('%S') then memberError='CODENAME REQUIRED'; return end
 local old=members[selected]; members[selected]=draft; if saveMembers() then draft=nil; memberMode='list' else members[selected]=old end
end
local virtualInput
local function wheel(e)
 if e.type~='mouse_scroll' then return 0 end
 local n=tonumber(e.button) or 0;return n>0 and -1 or (n<0 and 1 or 0)
end
local presets={rank={'DIRECTOR','HIGH COMMAND','DEPARTMENT CHIEF','SPECIALIST','SENIOR OPERATIVE','OPERATIVE','RECRUIT'},status={'ACTIVE','INACTIVE','SUSPENDED','MISSING','DECEASED','RETIRED'},role={'TECHNICIAN','PROGRAMMER','RESEARCHER','ENGINEER','SECURITY','MEDIC','FIELD OPERATIVE','INTELLIGENCE OFFICER','TORTURER'},conversion={'NONE','PARTIAL CYBERWARE','FULL-BORG','UNKNOWN'},integrity={'OPTIMAL','STABLE','DAMAGED','CRITICAL','UNASSESSED'}}
local function chooseField(k,title,initial)
 local options={};for _,v in ipairs(presets[k]) do options[#options+1]=v end
 local current=tostring(initial or '')
 if current~='' then local found=false;for _,v in ipairs(options) do if v==current then found=true end end;if not found then table.insert(options,1,current) end end
 local pos,off=1,0;for i,v in ipairs(options) do if v==current then pos=i end end
 off=math.max(0,pos-7)
 local dirty=true;local timer=os.startTimer(0.05)
 while true do
  if dirty then
   rect(125,49,535,262,C.bg);panel(136,60,514,244,title..' / SELECT')
   for i=1,7 do local n=off+i;local v=options[n];if v then rect(145,84+(i-1)*23,495,21,n==pos and C.dark or C.panel);text(152,90+(i-1)*23,short(v,65),C.white,9) end end
   button(145,251,90,'PREV');button(240,251,90,'NEXT');text(340,255,pos..' / '..#options,C.gray,8)
   button(145,278,110,'CANCEL');button(260,278,160,'CUSTOM');button(425,278,210,'CONFIRM');gpu.updateDisplay(id);dirty=false
  end
  local ev,a=os.pullEvent();local action
  if ev=='key' then if a==keys.escape then action='cancel' elseif a==keys.enter then action='confirm' elseif a==keys.up or a==keys.w then pos=math.max(1,pos-1);off=math.min(off,pos-1);dirty=true elseif a==keys.down or a==keys.s then pos=math.min(#options,pos+1);off=math.max(off,pos-7);dirty=true end
  elseif ev=='timer' and a==timer then
   for j=1,100 do if not gpu.hasEvents(id) then break end;local e=gpu.pollEvent(id);if not e then break end
    local delta=wheel(e);if delta~=0 then off=math.max(0,math.min(math.max(0,#options-7),off+delta));dirty=true
    elseif e.type=='mouse_click' then local x,y=e.x/sx,e.y/sy
     if x>=145 and x<640 and y>=84 and y<245 then local n=off+math.floor((y-84)/23)+1;if options[n] then pos=n;dirty=true end
     elseif y>=251 and y<268 then if x>=145 and x<235 then off=math.max(0,off-7);dirty=true elseif x>=240 and x<330 then off=math.min(math.max(0,#options-7),off+7);dirty=true end
     elseif y>=278 and y<295 then if x>=145 and x<255 then action='cancel' elseif x>=260 and x<420 then action='custom' elseif x>=425 and x<635 then action='confirm' end end
    end;if action then break end
   end;timer=os.startTimer(0.05)
  end
  if action then os.cancelTimer(timer);if action=='confirm' then return options[pos] elseif action=='custom' then return virtualInput(title,current,false,false) else return nil end end
 end
end
local function memberClick(x,y)
 if anatomyMode>0 then if y>=274 and y<291 then if x>=350 and x<415 then anatomyMode=0 elseif x>=420 and x<485 then if anatomyMode==5 then catalogOffset=math.max(0,catalogOffset-7) else anatomyMode=anatomyMode+1 end elseif x>=490 and x<555 and anatomyMode==5 then if catalogOffset+7<#catalog then catalogOffset=catalogOffset+7 end end end;return true end
 if memberMode=='list' and x>=420 and x<485 and y>=274 and y<291 then anatomyMode=selected=='0' and 1 or 5;catalogOffset=0;return true end
 if memberMode=='new' and x>=350 and x<614 and y>=164 and y<260 then local col=math.floor((x-350)/88);local r=math.floor((y-164)/24);local k=padKeys[r*3+col+1];if k=='CLR' then draft.number='' elseif k=='DEL' then draft.number=draft.number:sub(1,-2) elseif k then draft.number=(draft.number..k):sub(1,6) end;return true end
 if y>=94 and y<111 and x>=145 and x<310 and memberMode=='list' then if x<210 then draft={number=''}; memberMode='new'; memberError=''; local v=virtualInput('MEMBER IDENTIFICATION','',true,false); if v==nil then draft=nil;memberMode='list' else draft.number=v;finishMember() end elseif x>=215 and x<260 then offset=math.max(0,offset-8) elseif x>=265 then if offset+8<#ordered() then offset=offset+8 end end; return true end
 if memberMode=='list' and x>=145 and x<335 and y>=118 and y<278 then local k=ordered()[offset+math.floor((y-118)/20)+1]; if k then selected=k end; return true end
 if x>=350 and x<415 and y>=274 and y<291 then if memberMode=='list' then startEdit() else finishMember() end; return true end
 if x>=420 and x<485 and y>=274 and y<291 and memberMode~='list' then draft=nil; memberMode='list'; if not members[selected] then selected='0' end; return true end
 if memberMode=='edit' and x>=348 and x<640 and y>=137 and y<137+#fields()*18 then field=math.floor((y-137)/18)+1; local k=fields()[field][1];local v;if presets[k] then v=chooseField(k,fields()[field][2],draft[k]) else v=virtualInput(fields()[field][2],draft[k],false,false) end;if v~=nil then draft[k]=v end;return true end
end
local function memberInput(e,a)
 if memberMode=='list' then return false end
 local k=memberMode=='new' and 'number' or fields()[field][1]
 if e=='char' or e=='paste' then local s=tostring(a):gsub('[%c]',''); if memberMode=='new' then s=s:gsub('%D','') end; draft[k]=((draft[k] or '')..s):sub(1,memberMode=='new' and 6 or 240)
 elseif e=='key' then if a==keys.backspace then draft[k]=(draft[k] or ''):sub(1,-2) elseif a==keys.enter then if memberMode=='new' then finishMember() elseif field<#fields() then field=field+1 else finishMember() end elseif a==keys.tab and memberMode=='edit' then field=field%#fields()+1 elseif a==keys.escape then draft=nil; memberMode='list'; if not members[selected] then selected='0' end else return false end else return false end
 return true
end


virtualInput=function(title,initial,numeric,masked)
 local value=tostring(initial or '');local shift=false;local symbols=false
 local hits={};local layoutDirty=true;local valueDirty=true
 local function key(x,y,w,h,k,label)
  rect(x,y,w,h,C.dark);text(x+math.floor(w/2)-#(label or k)*3,y+math.floor(h/2)-5,label or k,C.white,10,true)
  hits[#hits+1]={x,y,w,h,k}
 end
 local function layout()
  hits={};rect(125,49,535,262,C.bg);panel(136,60,514,244,title)
  local rows=numeric and {'123','456','789','0'} or (symbols and {'1234567890','!@#$%&*()-','.,:;?/+=_'} or {'qwertyuiop','asdfghjkl','zxcvbnm'})
  for i,r in ipairs(rows) do
   local w=numeric and 95 or 47;local x=393-#r*w/2
   for j=1,#r do local k=r:sub(j,j);if shift then k=k:upper() end;key(x+(j-1)*w,119+(i-1)*30,w-3,28,k) end
  end
  if not numeric then key(145,215,78,28,'SHIFT',shift and 'CAPS ON' or 'SHIFT');key(227,215,78,28,'SYMBOL','123 / ABC');key(309,215,150,28,'SPACE');key(463,215,85,28,'NL','ENTER') end
  key(145,260,100,32,'CANCEL');key(249,260,85,32,'CLR');key(338,260,100,32,'DEL');key(442,260,198,32,'CONFIRM')
 end
 local function preview()
  rect(145,82,495,32,C.bg)
  local v=masked and string.rep('*',#value) or value:gsub('[%c]',' ')
  if #v>65 then v='...'..v:sub(-62) end
  text(151,86,v..'_',C.white,10);text(151,101,tostring(#value)..' CHARACTERS',C.gray,7)
 end
 local function apply(k,literal)
  if not literal then
   if k=='CANCEL' then return 'cancel' elseif k=='CONFIRM' then return 'confirm' elseif k=='SHIFT' then shift=not shift;layoutDirty=true;return elseif k=='SYMBOL' then symbols=not symbols;layoutDirty=true;return elseif k=='DEL' then value=value:sub(1,-2);valueDirty=true;return elseif k=='CLR' then value='';valueDirty=true;return elseif k=='SPACE' then k=' ' elseif k=='NL' then k='\n' end
  end
  if numeric then k=k:gsub('%D','') end
  value=(value..k):sub(1,numeric and 6 or 16000);valueDirty=true
 end
 local timer=os.startTimer(0.05)
 while true do
  if layoutDirty then layout();layoutDirty=false;valueDirty=true end
  if valueDirty then preview();gpu.updateDisplay(id);valueDirty=false end
  local ev,a=os.pullEvent();local result
  if ev=='char' or ev=='paste' then result=apply(tostring(a),true)
  elseif ev=='key' then if a==keys.enter or a==keys.numPadEnter then result='confirm' elseif a==keys.escape then result='cancel' elseif a==keys.backspace then result=apply('DEL') end
  elseif ev=='timer' and a==timer then
   for i=1,100 do
    if not gpu.hasEvents(id) then break end
    local v=gpu.pollEvent(id)
    if v and v.type=='mouse_click' then
     local xx,yy=v.x/sx,v.y/sy
     for _,h in ipairs(hits) do if xx>=h[1] and xx<h[1]+h[3] and yy>=h[2] and yy<h[2]+h[4] then result=apply(h[5]);break end end
     if result or layoutDirty then break end
    end
   end
   timer=os.startTimer(0.05)
  end
  if result then os.cancelTimer(timer);if result=='confirm' then return value else return nil end end
 end
end
local function echoArchive()
 local archive=dofile('oblivio_array/oblivio8/echo_archive.lua');local groups=archive.groups
 groups[#groups+1]={name='SESSIONS / RECOVERED',items=archive.experiments};groups[#groups+1]={name='RESIDUAL ECHOES',items=archive.echoes}
 local g,i,offset=1,1,0;local unlocked=false;local stage='idle';local message='';local lines={};local dirty=true
 local function wrap(entry) local out={};local source=entry.dynamicMemory and archive.roster or entry.lines;for _,l in ipairs(source or {}) do if #l==0 then out[#out+1]='' else while #l>90 do out[#out+1]=l:sub(1,90);l=l:sub(91) end;out[#out+1]=l end end;return out end
 while true do
  if dirty then gpu.clear(id,8,9,11);text(20,12,'ECHO // ARQUIVO-0831 / N-00 / 0007',C.gray,12,true);button(550,12,90,'CLOSE')
  if stage=='idle' then text(190,120,'NEMESIS',C.white,48,true);button(250,220,160,'OPEN ARCHIVE')
  elseif not unlocked then text(35,70,'NEURAL AUTHENTICATION / HEX',C.red,16,true);text(35,110,'45 55 20 54 4F 20 43 4F 4D 20 4D 45 44 4F',C.white,12);text(35,150,message,C.red,10);button(35,190,180,'ENTER DECODED KEY')
  else local entry=groups[g].items[i];text(20,45,groups[g].name,C.red,12,true);text(20,68,entry.title or entry.name,C.white,12,true);lines=wrap(entry);for j=1,12 do if lines[offset+j] then text(20,88+(j-1)*14,lines[offset+j],C.gray,9) end end
   button(20,280,95,'CATEGORY');button(120,280,85,'PREV FILE');button(210,280,85,'NEXT FILE');button(300,280,85,'PAGE UP');button(390,280,85,'PAGE DOWN');text(490,284,i..'/'..#groups[g].items,C.gray,8)
  end;gpu.updateDisplay(id);dirty=false end
  local timer=os.startTimer(0.05);local ev,a=os.pullEvent();if ev=='key' and a==keys.escape then return end
  if ev=='timer' and a==timer then while gpu.hasEvents(id) do local v=gpu.pollEvent(id);if v and unlocked and wheel(v)~=0 then offset=math.max(0,math.min(math.max(0,#lines-12),offset+wheel(v)*3));dirty=true elseif v and v.type=='mouse_click' then local xx,yy=v.x/sx,v.y/sy;dirty=true
   if xx>=550 and yy>=12 and yy<29 then return end
   if stage=='idle' and xx>=250 and xx<410 and yy>=220 and yy<237 then stage='gate';break
   elseif stage=='gate' and not unlocked and xx>=35 and xx<215 and yy>=190 and yy<207 then local k=virtualInput('HEX / DECODED KEY','',false,false);if k and k:upper():gsub('^%s+',''):gsub('%s+$',''):gsub('%s+',' ')=='EU TO COM MEDO' then unlocked=true else message='ACCESS DENIED' end;break
   elseif unlocked and yy>=280 and yy<297 then if xx>=20 and xx<115 then g=g%#groups+1;i=1;offset=0 elseif xx>=120 and xx<205 then i=math.max(1,i-1);offset=0 elseif xx>=210 and xx<295 then i=math.min(#groups[g].items,i+1);offset=0 elseif xx>=300 and xx<385 then offset=math.max(0,offset-12) elseif xx>=390 and xx<475 then if offset+12<#lines then offset=offset+12 end end;break end
  end end end
 end
end

local groupIndex=1;local recIndex=1;local notice='';local pending=nil
local function moduleGroup() local g=core.groups[names[page]];return g and g[groupIndex] end
local function drawModule()
 local g=moduleGroup();local db=core.records();local r=db[g] or {};local v=r[recIndex]
 panel(136,72,514,152,g);text(145,94,'RECORD '..recIndex..' / '..#r,C.gray,8)
 if v then text(145,110,short(v.title,75),C.white,10,true);local body=tostring(v.body or ''):gsub('\n',' ');for i=0,4 do text(145,128+i*13,body:sub(i*85+1,(i+1)*85),C.gray,8) end end
 if page==4 then button(145,180,180,'ECHO / NEMESIS') end;button(145,202,75,'CATEGORY');button(225,202,65,'PREV');button(295,202,65,'NEXT');button(365,202,65,'NEW');button(435,202,65,'EDIT');text(510,206,short(notice,20),C.gray,7)
end
local function moduleClick(x,y)
 if page==4 and y>=180 and y<197 and x>=145 and x<325 then echoArchive();return true end
 if y<202 or y>=219 then return false end
 local g=moduleGroup();local r=core.records()[g] or {}
 if x>=145 and x<220 then groupIndex=groupIndex%#core.groups[names[page]]+1;recIndex=1
 elseif x>=225 and x<290 then recIndex=math.max(1,recIndex-1)
 elseif x>=295 and x<360 then recIndex=math.min(math.max(1,#r),recIndex+1)
 elseif x>=365 and x<500 then local i=x<430 and #r+1 or recIndex;local old=r[i];local title=virtualInput('TITLE',old and old.title,false,false);if title==nil then return true end;local body=virtualInput('BODY',old and old.body,false,false);if body==nil then return true end;local ok,e=pcall(core.put,g,i,title,body,'000',5);notice=ok and 'SAVED' or tostring(e);if ok then recIndex=i end
 else return false end;return true
end
local function securityClick(x,y)
 if y>=94 and y<130 and x>=145 and x<625 then local n=math.floor((x-145)/80)+1;if pending==n then core.eclipse(n,'000',5);pending=nil else pending=n end;return true end
 if y>=180 and y<197 then local scopes={'LOCAL','SECTOR','FLOOR','VERTICAL','CONTAINMENT','TOTAL','ABSOLUTE','RELEASE'};local i=math.floor((x-145)/62)+1;if x>=145 and scopes[i] then local s=scopes[i];if pending==s then core.lock(s,'000',5);pending=nil else pending=s end;return true end end
end
local chromeReady=false
local function render()
 if not chromeReady then
 gpu.clear(id,8,9,11); rect(0,0,660,2,C.red)
 rect(0,3,660,42,{13,14,18}); rect(0,47,123,264,{12,13,16})
 for k=1,12 do rect(130+k*42,48,1,3,C.line) end
 local ok,result=pcall(gpu.loadPNGRegionBytes,id,headerPNG,math.floor(10*sx),math.floor(5*sy),math.floor(88*sx),math.floor(37*sy))
 if not ok or result==false then text(12,7,'OBLIVIO',C.red,20,true) end
 text(108,12,'CENTRAL INTELLIGENCE',C.gray,10,true); text(108,27,'SYSTEM / RESTRICTED',C.gray,8)
 text(480,25,'TERMINAL '..os.getComputerID(),C.green,8)
 rect(0,46,660,1,C.line); rect(124,47,1,264,C.line)
 text(9,51,'DEPARTMENTS',C.gray,7)
 chromeReady=true
 end
 rect(125,49,535,262,C.bg)
 for i=1,#names do drawNav(i) end
 if false then
  rect(130,49,262,258,{65,8,15}); rect(392,49,263,258,{8,26,65}); for k=1,12 do rect(130,49+k*20,525,1,{24,17,29}) end; rect(391,49,2,258,C.white); text(310,125,'ZERO',C.white,55,true); text(280,200,'PROTOCOL / VISUAL MODE',C.white,12); text(280,225,'NO CONTROL OVERRIDE',C.gray,9)
 else
  text(136,51,names[page]..' // DIRECTORY',C.red,11,true); text(552,53,string.format('NODE %02d / 11',page),C.gray,8)
  if page==1 then
   local cards={{'ENGINE','DIRECT GPU'},{'RESOLUTION',W..' x '..H},{'TERMINAL',tostring(os.getComputerID())},{'SYSTEM','OPERATIONAL'}}
   for i,a in ipairs(cards) do local x=136+(i-1)*130; panel(x,72,124,39,a[1]); text(x+8,92,a[2],C.white,10,true) end
   panel(136,120,290,104,'CORE / LIVE TELEMETRY'); row(145,142,'UPTIME',math.floor(os.clock())..' s'); row(145,159,'PERIPHERALS',#peripheral.getNames()); row(145,176,'FREE DISK',fs.getFreeSpace('oblivio_array')..' B'); row(145,193,'GAME TIME',textutils.formatTime(os.time(),true))
   panel(435,120,215,104,'CLASSIFIED / NEMESIS'); row(444,142,'ARCHIVE','0831'); row(444,159,'SUBJECT','N-00'); row(444,176,'SESSION','0007'); row(444,193,'ACCESS','RESTRICTED')
  elseif page==3 then
   drawMembers()
  elseif page==2 then
   local s=core.state();panel(136,72,514,152,'ECLIPSE / SECURITY');for i,n in ipairs(core.levels) do local x=145+(i-1)*80;rect(x,94,76,36,i==s.eclipse and C.red or C.dark);text(x+3,98,string.format('%02d',i),C.white,10,true);text(x+3,115,short(n,14),C.white,7) end
   text(145,140,'ACTIVE: '..core.levels[s.eclipse]..' / '..tostring(s.scope or 'RELEASE'),C.white,9);text(145,155,'Select twice to confirm: '..tostring(pending or '-'),C.gray,8)
   for i,n in ipairs({'LOCAL','SECTOR','FLOOR','VERTICAL','CONTAIN','TOTAL','ABSOLUTE','RELEASE'}) do button(145+(i-1)*62,180,60,n) end
   local p=detector();text(145,207,p and ('CONTACTS: '..#p) or 'DETECTOR OFFLINE',C.gray,8);text(350,207,'LOGICAL STATE / NO OUTPUT MAPPING',C.gray,7)
  elseif page==10 then
   panel(136,72,514,152,'DATA CORE / READ ONLY DIAGNOSTICS'); local a=peripheral.find('array_drive'); text(145,94,a and 'ARRAY DRIVE DETECTED' or 'ARRAY DRIVE OFFLINE',a and C.green or C.gray,10); if a then local ok,d=pcall(a.getDrives); text(145,115,ok and ('DRIVE ENTRIES: '..tostring(type(d)=='table' and #d or 0)) or 'DRIVE QUERY FAILED',C.white,9); local ok2,b=pcall(a.getArrays); text(145,135,ok2 and ('ARRAY ENTRIES: '..tostring(type(b)=='table' and #b or 0)) or 'ARRAY QUERY FAILED',C.white,9) end; text(145,155,'LOCAL FREE: '..tostring(fs.getFreeSpace('oblivio_array')),C.white,9);
  elseif page==11 then
   panel(136,72,514,152,'LOCAL PERIPHERALS'); for i,n in ipairs(peripheral.getNames()) do if i<=7 then text(145,88+i*16,n..' / '..tostring(peripheral.getType(n)),C.white,9) end end
  elseif page==8 then
   panel(136,72,514,152,'ZERO / AUTHORITY');text(145,100,'ECLIPSE AND LOCKDOWN: CORE SECURITY',C.white,10);text(145,130,'OTHER PROTOCOLS NOT CONFIGURED',C.gray,9)
  elseif moduleGroup() then drawModule()
  end
  if page~=3 then panel(136,232,514,70,'SYSTEM EVENT LOG'); for i=1,math.min(4,#log) do text(145,245+i*11,log[#log-i+1],C.gray,8) end end
 end
 rect(0,312,660,18,C.dark); text(10,316,'OBLIVIO // RESTRICTED ACCESS',C.red,8); text(260,316,'R BOOT / Q EXIT / '..requested..'X',C.gray,8); text(608,318,'8.0 / 8.0 CORE',{105,85,90},6)
 gpu.updateDisplay(id)
end
local kb=peripheral.find('tm_keyboard'); if kb and kb.setFireNativeEvents then pcall(kb.setFireNativeEvents,true) end
local function selectPage(n)
 if n==page or not names[n] then return end
 local last=0
 animate(0.22,function(t) local u=1-(1-t)^3; local n=math.floor(535*u); if n>last then rect(125+last,49,n-last,262,C.bg); last=n end end)
 page=n; groupIndex=1;recIndex=1;pending=nil; record('OPEN '..names[n]); render()
end
term.clear(); term.setCursorPos(1,1); print('OBLIVIO OS 8.0 / SELECT & SCROLL'); print('1-9 / 0 DATA CORE / S SYSTEM'); print('Mouse click / UP/DOWN / R full boot / Q exit'); print(W..' x '..H..' / '..requested..'x')
record('DIRECT ENGINE INITIALIZED'); boot(); gpu.clear(id,0,0,0); rect(0,0,330,330,C.dark); rect(330,0,330,330,C.blue); text(275,125,'ZERO',C.white,55,true); text(260,195,'AUTHORITY VERIFIED',C.white,12,true); local last=0; animate(0.55,function(t) local n=math.floor(330*t); if n>last then rect(329,last,2,n-last,C.white); last=n end end); sleep(0.15); render()
local function hit(x,y)
 if type(x)~='number' or type(y)~='number' then return nil end
 x,y=x/sx,y/sy
 if x<5 or x>=119 or y<64 then return nil end
 local n=math.floor((y-64)/21)+1
 if names[n] and (y-64)%21<18 then return n end
end
local lastActivity=now()
local idle=false
local function wake() idle=false; lastActivity=now(); chromeReady=false; render() end
local function poll()
 local scrollDirty=false
 local nextHover=hover
 local target=nil
 for i=1,100 do
  if not gpu.hasEvents(id) then break end
  local e=gpu.pollEvent(id)
  if type(e)~='table' then break end
  if idle then if e.type=='mouse_click' or wheel(e)~=0 then wake(); return end
  elseif wheel(e)~=0 then
   lastActivity=now();local delta=wheel(e);local x,y=e.x/sx,e.y/sy
   if page==3 and anatomyMode==5 and x>=348 then catalogOffset=math.max(0,math.min(math.max(0,#catalog-7),catalogOffset+delta));scrollDirty=true
   elseif page==3 and memberMode=='list' and anatomyMode==0 and x>=136 and x<341 then offset=math.max(0,math.min(math.max(0,#ordered()-8),offset+delta));scrollDirty=true
   elseif moduleGroup() and x>=136 then local r=core.records()[moduleGroup()] or {};recIndex=math.max(1,math.min(math.max(1,#r),recIndex+delta));scrollDirty=true end
  elseif e.type=='mouse_hover' then nextHover=hit(e.x,e.y)
  elseif e.type=='mouse_click' and (e.button==1 or e.button==2) then
   lastActivity=now()
   local n=hit(e.x,e.y)
   if n then target=n elseif page==3 and memberClick(e.x/sx,e.y/sy) then render() elseif page==2 and securityClick(e.x/sx,e.y/sy) then render() elseif moduleGroup() and moduleClick(e.x/sx,e.y/sy) then chromeReady=false;render() end
  end
 end
 local previous=hover
 local changed=nextHover~=hover
 hover=nextHover
 if target and target~=page then selectPage(target)
 elseif scrollDirty then render()
 elseif changed then drawNav(previous); drawNav(hover); gpu.updateDisplay(id) end
end
local inputTimer=os.startTimer(0.05)
local timer=os.startTimer(12)
local idleTimer=os.startTimer(0.5)
while true do
 local e,a=os.pullEvent()
 if idle and (e=='key' or e=='char' or e=='paste') then wake()
 elseif e=='timer' and a==idleTimer then
  if not idle and now()-lastActivity>=60 then idle=true; idleStart(true,false) elseif idle then idleTick(true) end
  idleTimer=os.startTimer(0.5)
 elseif not idle and page==3 and memberInput(e,a) then lastActivity=now(); render()
 elseif e=='char' then lastActivity=now(); local n=tonumber(a); if a:lower()=='q' then break elseif a:lower()=='r' then boot(); chromeReady=false; render() elseif a:lower()=='w' then selectPage((page-2)%#names+1) elseif a:lower()=='s' then selectPage(page%#names+1) elseif n then selectPage(n==0 and 10 or n) end
 elseif e=='key' then lastActivity=now(); if a==keys.up then selectPage((page-2)%#names+1) elseif a==keys.down then selectPage(page%#names+1) end
 elseif e=='timer' and a==inputTimer then poll(); inputTimer=os.startTimer(0.05)
 elseif e=='timer' and a==timer then if not idle and (page==1 or page==2 or page==10 or page==11) then render() end; timer=os.startTimer(12) end
end
record('TERMINAL CLOSED')
]========]
files['oblivio_array/oblivio8/main.lua']=[========[
local S=dofile('oblivio_array/oblivio8/secure.lua')
local root='oblivio_array/oblivio8/'
local core=dofile(root..'core8.lua')
local function loadData(n,default)
 local f=fs.open(root..n,'r'); if not f then return default end
 local t=textutils.unserialize(f.readAll()); f.close(); assert(type(t)=='table','Invalid data: '..n); return t
end
local function save(n,t)
 local p=root..n; local tmp=p..'.tmp'; local f=assert(fs.open(tmp,'w')); f.write(textutils.serialize(t));f.close()
 if fs.exists(p..'.bak') then fs.delete(p..'.bak') end
 if fs.exists(p) then fs.move(p,p..'.bak') end
 fs.move(tmp,p)
end
local function ask(s,mask) write(s..': ');return read(mask) end
local function pause() print('ENTER to return');read() end
local function hash(p,s) local h=p; for i=1,1200 do h=S.sha256(s..h) end;return h end
local function credential(p) local s=S.sha256(tostring(os.epoch('utc'))..tostring(math.random()));return {salt=s,hash=hash(p,s)} end
local function paint(z)
 term.setPaletteColor(colors.red,0xA52C43);term.setPaletteColor(colors.blue,0x2359A9)
 term.setPaletteColor(colors.gray,0x25272D);term.setPaletteColor(colors.lightGray,0xA7ABB4)
 term.setBackgroundColor(colors.black);term.setTextColor(colors.white);term.clear()
 local w,h=term.getSize();term.setCursorPos(1,1);term.setBackgroundColor(colors.red);term.write(string.rep(' ',w));term.setCursorPos(2,1);term.write('OBLIVIO // ADMIN 8.0')
 if z then term.setBackgroundColor(colors.blue);term.setCursorPos(math.floor(w/2)+1,1);term.write(string.rep(' ',w-math.floor(w/2)));term.setCursorPos(math.floor(w/2)+2,1);term.write('ZERO / SUPREME') end
 term.setBackgroundColor(colors.black);term.setCursorPos(2,3);term.setTextColor(colors.lightGray);term.write('CENTRAL '..os.getComputerID()..' / ARRAY-00');term.setTextColor(colors.white);term.setCursorPos(2,5)
end
local function status(msg,ok)
 local w,h=term.getSize();term.setCursorPos(1,h);term.setBackgroundColor(ok and colors.blue or colors.red);term.clearLine();term.write(msg:sub(1,w));term.setBackgroundColor(colors.black);sleep(0.5)
end
local function menu(who,level)
 local labels={'DirectGPU interface','Personnel accounts','Archives','Intelligence / KORPS','Projects / experiments','ECHO / via ARCHIVES','ECLIPSE / Security','Infrastructure registry','Data Core diagnostics','Response registry','System / audit','Logout'}
 local page=1;local selected=1
 while true do
 paint(who=='000');local w,h=term.getSize();local count=math.max(1,h-7);local pages=math.ceil(#labels/count);page=math.min(page,pages)
 term.setCursorPos(2,4);term.write('SESSION '..who..' / L'..level..'')
 for j=1,count do local i=(page-1)*count+j;if labels[i] then term.setCursorPos(2,5+j);term.setBackgroundColor(i==selected and colors.red or colors.gray);term.write((string.format('%02d  %s',i,labels[i])..string.rep(' ',w)):sub(1,w-2)) end end
 term.setBackgroundColor(colors.black);term.setCursorPos(1,h);term.write('W/S / Enter / Click  '..page..'/'..pages)
 local e,a,b,c=os.pullEvent();if e=='mouse_click' and c>=6 and c<=5+count then local i=(page-1)*count+c-5;if labels[i] then return i==12 and 'q' or tostring(i) end elseif e=='key' then if a==keys.up or a==keys.w then selected=math.max(1,selected-1) elseif a==keys.down or a==keys.s then selected=math.min(#labels,selected+1) elseif a==keys.enter then return selected==12 and 'q' or tostring(selected) elseif a==keys.escape then return 'q' end;page=math.ceil(selected/count) end
 end
end
local external=false
local busy=false
local zero=false
local locked=true
local function standbyWorker()
 local engine=nil; local drawn=false; local lastMode=nil
 while true do
  if external then drawn=false; sleep(0.1)
  else
   busy=true
   local ok,err=pcall(function()
    if not engine then engine=assert(loadfile(root..'direct.lua'))('4','standby') end
    local mode=tostring(zero)..tostring(locked)
    if not drawn or mode~=lastMode then engine.start(zero,locked); drawn=true; lastMode=mode else engine.tick(zero) end
   end)
   busy=false
   if not ok then local f=fs.open(root..'gpu_error.log','w'); if f then f.write(tostring(err)); f.close() end; engine=nil; drawn=false; sleep(3) else sleep(0.5) end
  end
 end
end
local function externalRun(name,...)
 external=true; while busy do sleep(0.05) end
 local ok,result=pcall(shell.run,root..name,...)
 external=false
 if not ok then error(result,0) end
 return result
end
local function admin()
local accounts=loadData('accounts.dat',{})
if not accounts['000'] then
 print('INITIAL SETUP / ZERO 000'); local p=ask('New password (8+ characters)','*'); assert(#p>=8,'Password too short'); assert(p==ask('Confirm','*'),'Mismatch'); accounts['000']=credential(p);accounts['000'].level=5;save('accounts.dat',accounts)
end
local db=loadData('records.dat',{})
local state=loadData('state.dat',{eclipse=1,lockdown=false,absolute=false})
local function audit(s) local f=assert(fs.open(root..'audit.log','a'));f.writeLine(tostring(os.epoch('utc'))..' '..s);f.close() end
local function registry(name,level)
 db[name]=db[name] or {}; local r=db[name]
 while true do
 print(name..' / '..#r..' records');for i,v in ipairs(r) do print(i..' '..v.title) end
 local a=ask('Number to read / N new / E edit / Q return'):lower(); if a=='q' then return end
 local i=tonumber(a); if i and r[i] then print(r[i].body);pause()
 elseif level>=4 and (a=='n' or a=='e') then
 local j=a=='n' and #r+1 or tonumber(ask('Record number'));if j and (r[j] or j==#r+1) then
 local title=ask('Title'); print('Text lines; enter .END to finish');local lines={};while true do local l=read();if l=='.END' then break end;lines[#lines+1]=l end
 r[j]={title=title,body=table.concat(lines,'\n')};save('records.dat',db);audit('EDIT '..name..' '..j) end end
 end
end
while true do
 locked=true;zero=false;paint(false); local w,h=term.getSize(); term.setCursorPos(2,5);term.setTextColor(colors.red);print('IDENTITY VERIFICATION');term.setTextColor(colors.lightGray);print(' GPU: '..(peripheral.find('directgpu') and 'CONNECTED' or 'OFFLINE'));print(' ARRAY: '..(fs.isDriveRoot('oblivio_array') and 'MOUNTED' or 'OFFLINE'));print('');term.setTextColor(colors.white);local who=ask('Member ID');local a=accounts[who];local p=ask('Password','*');status('VERIFYING CREDENTIALS',true)
 if a and not a.disabled and hash(p,a.salt)==a.hash then
 locked=false;zero=who=='000';audit('LOGIN '..who);local level=a.level;paint(who=='000');status('ACCESS AUTHORIZED',true)
 while true do
 local k=menu(who,level);if k=='q' then break end;term.clear();term.setCursorPos(1,1)
 if k=='1' and level==5 then externalRun('direct.lua','4')
 elseif k=='2' and level==5 then
 for id,v in pairs(accounts) do print(id..' L'..v.level..(v.disabled and ' SUSPENDED' or '')) end
 local id=ask('Member ID to create/update (not 000)');if id:match('^%d%d%d$') and id~='000' then local l=tonumber(ask('Level 1-4'));if l and l>=1 and l<=4 and l%1==0 then local pw=ask('Password (8+)','*');if #pw>=8 then accounts[id]=credential(pw);accounts[id].level=l;save('accounts.dat',accounts);audit('ACCOUNT '..id) end end end;pause()
 elseif k=='3' and level>=2 then
 if level==5 then registry('ARCHIVES',level) else print('Archive gateway not configured for non-ZERO');pause() end
 elseif k=='4' and level>=2 then registry('KORPS / THREATS',level)
 elseif k=='5' and level>=2 then registry('PROJECTS / EXPERIMENTS',level)
 elseif k=='6' and level==5 then externalRun('direct.lua','4')
 elseif k=='7' and level>=3 then
 state=core.state();print('ECLIPSE '..state.eclipse..' / '..core.levels[state.eclipse]);for i,n in ipairs(core.levels) do print(i..' '..n) end;local n=tonumber(ask('Level (0 cancel)'));if n and n>=1 and n<=6 and n%1==0 then if ask('Type CONFIRM')=='CONFIRM' then local ok,e=pcall(core.eclipse,n,who,level);if not ok then print(e) end end end
 if level>=4 then local v=ask('LOCAL / SECTOR / FLOOR / VERTICAL / CONTAINMENT / TOTAL / ABSOLUTE / RELEASE'):upper();if ({LOCAL=true,SECTOR=true,FLOOR=true,VERTICAL=true,CONTAINMENT=true,TOTAL=true,ABSOLUTE=true,RELEASE=true})[v] and ask('Type CONFIRM')=='CONFIRM' then local ok,e=pcall(core.lock,v,who,level);if not ok then print(e) end end end;pause()
 elseif k=='8' and level>=3 then registry('INFRASTRUCTURE / SENSORS',level)
 elseif k=='9' and level>=4 then print('Internal free: '..tostring(fs.getFreeSpace('/')));for _,n in ipairs(peripheral.getNames()) do if peripheral.hasType(n,'array_drive') then local d=peripheral.wrap(n);print(n);for _,m in ipairs({'getDrives','getArrays'}) do if d[m] then local ok,v=pcall(d[m]);print(m..': '..(ok and textutils.serialize(v) or tostring(v))) end end end end;pause()
 elseif k=='10' and level>=3 then registry('RESPONSE / DIRECTIVES',level)
 elseif k=='11' and level==5 then for _,n in ipairs(peripheral.getNames()) do print(n..' '..tostring(peripheral.getType(n))) end;print('Audit: '..root..'audit.log');local f=fs.open(root..'gpu_error.log','r');if f then print('Last GPU error: '..f.readAll());f.close() end;pause()
 else print('Access denied / unavailable');pause() end
 end
 else audit('LOGIN FAILURE '..who);status('ACCESS DENIED',false);sleep(2) end
end

end
parallel.waitForAny(admin,standbyWorker)
]========]
files['oblivio_array/oblivio8/start.lua']=[========[
local v='oblivio_array'; if not fs.isDriveRoot(v) then assert(peripheral.call('right','mountArray',0,v),'Mount failed') end; assert(fs.isDriveRoot(v),'Array not mounted'); shell.run(v..'/oblivio8/main.lua')
]========]
files['oblivio_array/oblivio8/core8.lua']=[========[
local M={}
local root='oblivio_array/oblivio8/'
M.levels={'DORMANT','VIGIL','BREACH','HOSTILE','CRISIS','TOTAL ECLIPSE'}
M.threats={'NEGLIGIBLE','LOW','MODERATE','HIGH','SEVERE','CATASTROPHIC','EXTINCTION'}
function M.load(n,d)
 local f=fs.open(root..n,'r');if not f then return d end
 local v=textutils.unserialize(f.readAll());f.close();assert(type(v)=='table','Invalid '..n);return v
end
function M.save(n,v)
 local p=root..n;local f=assert(fs.open(p..'.tmp','w'));f.write(textutils.serialize(v));f.close()
 if fs.exists(p..'.bak') then fs.delete(p..'.bak') end
 if fs.exists(p) then fs.move(p,p..'.bak') end
 local ok,e=pcall(fs.move,p..'.tmp',p);if not ok then if fs.exists(p..'.bak') then fs.copy(p..'.bak',p) end;error(e) end
end
function M.audit(who,msg) local f=assert(fs.open(root..'audit.log','a'));f.writeLine(os.epoch('utc')..' '..who..' '..msg);f.close() end
function M.state() return M.load('state.dat',{eclipse=1,lockdown=false,absolute=false}) end
function M.eclipse(n,who,level)
 assert(level>=3 and n>=1 and n<=6 and n%1==0 and (n<6 or who=='000'),'Denied')
 local s=M.state();assert(s.eclipse~=6 or who=='000','ZERO required');s.eclipse=n;M.save('state.dat',s);M.audit(who,'ECLIPSE '..n);return s
end
function M.lock(scope,who,level)
 assert(level>=4,'Denied');local s=M.state();assert(not s.absolute or who=='000','ZERO required')
 assert(scope~='ABSOLUTE' or who=='000','ZERO required');s.lockdown=scope~='RELEASE';s.absolute=scope=='ABSOLUTE';s.scope=scope;M.save('state.dat',s);M.audit(who,'LOCKDOWN '..scope);return s
end
M.groups={['ARCHIVES']={'ARCHIVES'},['RESEARCH']={'PROJECTS','EXPERIMENTS','SUBJECTS','PROTOTYPES','SUBSTANCES','CYBERWARE'},['INTELLIGENCE']={'THREATS','KORPS','RPL','THR','INC','KRP','KSC'},['RESPONSE']={'PROTOCOLS','DIRECTIVES','BROADCASTS'},['INFRASTRUCTURE']={'ACCESS','TRANSPORT','POWER','LIGHTING','MACHINERY','STORAGE','CONTAINMENT','SENSORS','DEVICES'}}
function M.records() return M.load('records.dat',{}) end
function M.put(group,index,title,body,who,level)
 assert(level>=4 and title:match('%S'),'Denied or empty title');local db=M.records();local r=db[group] or {};db[group]=r;assert(index>=1 and index<=#r+1,'Invalid index');local old=r[index];local history=old and old.history or {};if old then history[#history+1]={title=old.title,body=old.body,author=old.author} end;r[index]={title=title,body=body,author=who,updated=os.epoch('utc'),history=history};M.save('records.dat',db);M.audit(who,'EDIT '..group..' '..index)
end
return M
]========]
files['oblivio_array/oblivio8/echo_archive.lua']=[========[
local captivityDays={
 {name='DIA 01',title='DIA 01 // A PRIMEIRA NOITE',lines={
  'OBLIVIO // REGISTRO 01/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA NOITE',
  '',
  'RELATORIO OBLIVIO:',
  'A porta se fechou e nao houve qualquer explicacao. O isolamento impediu Nemesis de medir o tempo. Em uma caixa proxima, Corsa se agitava, mas ela nao conseguia alcanca-lo. Devoto e Belladonna identificaram imediatamente esse vinculo como uma forma de pressao.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu chamava Hunter porque era a voz que mais queria ouvir. Quando tentei acalmar o Corsa, percebi que minha voz tremia mais que a dele. Eu nao sabia onde estava, nem se alguem sabia que eu tinha desaparecido.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... voce consegue me ouvir? Eu nao consigo ver a porta. Eu so quero tirar o Corsa daqui.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 02',title='DIA 02 // A PRIMEIRA ASA',lines={
  'OBLIVIO // REGISTRO 02/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA ASA',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto feriu uma das asas do Corsa diante de Nemesis. Belladonna registrou sua reacao e repetiu perguntas sobre a KORPS. Nemesis se recusou a responder. OBLIVIO interpretou seu desespero como uma oportunidade, mas nao obteve colaboracao.',
  '',
  'MEMORIA RECUPERADA:',
  'Ele tentou se mover e nao conseguiu. Eu pedia que parassem e repetia que ele nao sabia nada. Eles me olhavam como se cada palavra minha fosse apenas mais uma medida de laboratorio.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu devia ter protegido ele. Eu era responsavel por tanta gente. Por que nao consigo salvar uma abelhinha?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 03',title='DIA 03 // SEM RESPOSTA',lines={
  'OBLIVIO // REGISTRO 03/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM RESPOSTA',
  '',
  'RELATORIO OBLIVIO:',
  'As agressoes ao Corsa continuaram enquanto OBLIVIO procurava dados sobre o Soro Overclock. Belladonna alternou interrogatorios com longos periodos de silencio. Nemesis nao revelou informacoes; os pesquisadores passaram a estudar a possibilidade de extracao neural forcada.',
  '',
  'MEMORIA RECUPERADA:',
  'O Corsa ainda estava vivo. Eu me agarrava a isso. Fiquei tentando lembrar de cada pessoa que poderia encontrar aquela sala, mas os nomes nao abriam a porta.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Kannytsu... se voce estivesse aqui, saberia o que fazer? Eu nao consigo fazer eles pararem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 04',title='DIA 04 // A ESPADA',lines={
  'OBLIVIO // REGISTRO 04/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A ESPADA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO voltou suas perguntas para a Requiem. Devoto manteve o Corsa ferido sob observacao, e Belladonna anotou cada mudanca na voz de Nemesis. Nenhuma resposta deliberada foi obtida.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sabia o que a Requiem significava para a KORPS. Nao podia entregar o que eles queriam. Mas quando olhava para o Corsa, o silencio parecia uma crueldade que eu mesma estava escolhendo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Lirio... eu nao quero que ele sofra por minha causa. Mas eu nao posso contar. Eu nao posso.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 05',title='DIA 05 // O PRECO DO SILENCIO',lines={
  'OBLIVIO // REGISTRO 05/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O PRECO DO SILENCIO',
  '',
  'RELATORIO OBLIVIO:',
  'Durante novas sessoes de coacao, Devoto voltou a mutilar Corsa. Belladonna exigiu dados sobre os Reparos Extras. A recusa de Nemesis foi registrada como persistente, apesar de seu evidente sofrimento emocional.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentei negociar outra coisa. Pedi agua, descanso, qualquer coisa que ajudasse o Corsa. Eles so repetiam perguntas. Descobri que, naquela sala, ate a compaixao tinha sido transformada em instrumento.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... voce me disse uma vez que ninguem ficaria para tras? Eu nao sei mais o que fazer.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 06',title='DIA 06 // O ULTIMO ZUMBIDO',lines={
  'OBLIVIO // REGISTRO 06/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O ULTIMO ZUMBIDO',
  '',
  'RELATORIO OBLIVIO:',
  'O estado do Corsa se agravou. Nemesis permaneceu ao lado dele sem poder prestar ajuda. A OBLIVIO encerrou a sessao sem registrar qualquer colaboracao voluntaria e manteve o animal sob observacao ate o dia seguinte.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu falava baixinho para ele nao ter medo. Disse que, quando saissimos dali, eu o levaria para um lugar cheio de flores. Nao sei se ele me escutava. Eu precisava acreditar que sim.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Corsa... fica comigo. Eu prometo que vou achar uma saida. So mais um dia, por favor.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 07',title='DIA 07 // O DIA EM QUE PAROU',lines={
  'OBLIVIO // REGISTRO 07/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O DIA EM QUE PAROU',
  '',
  'RELATORIO OBLIVIO:',
  'Corsa morreu no setimo dia, em consequencia dos ferimentos acumulados. Devoto e Belladonna registraram o luto de Nemesis. Mesmo nesse momento, nao houve divulgacao voluntaria de informacoes da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Esperei ouvir o zumbido dele. Fiquei em silencio para nao perder o menor som. Quando entendi que nao ouviria mais nada, a sala pareceu maior e mais vazia. Eu continuava chamando o nome dele.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nao me digam para ficar calma. Voces mataram o Corsa. Ele so queria ficar comigo.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 08',title='DIA 08 // A AUSENCIA',lines={
  'OBLIVIO // REGISTRO 08/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A AUSENCIA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO manteve Nemesis isolada e monitorou respostas a sons semelhantes ao zumbido de uma abelha. Os resultados indicaram forte associacao afetiva. Nenhum dado foi entregue por escolha da paciente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ainda olhava para onde a caixa ficava. Por um instante, achei que ele estava ali. Depois lembrei. Nao sei o que e pior: esquecer por um segundo ou lembrar de novo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... voce ouviu isso? Eu sei que nao pode ser ele. Mas eu queria tanto que fosse.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 09',title='DIA 09 // SONO INTERROMPIDO',lines={
  'OBLIVIO // REGISTRO 09/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SONO INTERROMPIDO',
  '',
  'RELATORIO OBLIVIO:',
  'Luzes e sinais sonoros interromperam repetidamente o descanso de Nemesis. Os interrogatorios continuaram, agora combinados com tentativas de leitura de memoria. O consentimento permaneceu negado.',
  '',
  'MEMORIA RECUPERADA:',
  'Toda vez que adormecia, sonhava com o Corsa voando. Acordava com a certeza de que ainda poderia protege-lo, e entao via a mesma parede. Ja nao sabia quando tinha sido a ultima vez que dormi de verdade.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nyrex... me deixa dormir. Eu so quero sonhar com ele mais uma vez.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 10',title='DIA 10 // O VIDRO',lines={
  'OBLIVIO // REGISTRO 10/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: O VIDRO',
  '',
  'RELATORIO OBLIVIO:',
  'Nemesis foi colocada diante de uma superficie de observacao. OBLIVIO manteve seus operadores fora de vista e registrou sua resposta ao isolamento. A paciente continuou reconhecendo os nomes de seus companheiros.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu via meu reflexo e tentava lembrar da pessoa que tinha sido antes de tudo isso. Eu ainda era Nemesis. Ainda sabia quem eram meus amigos. Isso era tudo o que eu tinha.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Manntys... se estiver do outro lado, fala comigo. Nem precisa abrir a porta. So responde.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 11',title='DIA 11 // A PROMESSA',lines={
  'OBLIVIO // REGISTRO 11/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PROMESSA',
  '',
  'RELATORIO OBLIVIO:',
  'O interrogatorio explorou a relacao afetiva de Nemesis com Hunter. Nao foi recuperada nenhuma prova de que Hunter soubesse do local do cativeiro. O sentimento de abandono foi registrado como percepcao da paciente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu imaginava os passos dele no corredor. Tentava reconhecer sua voz em cada ruido. Eu tinha tanta certeza de que ele viria que comecei a me sentir culpada por duvidar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu ainda estou aqui. Eu esperei hoje tambem. Voce sabe que eu desapareci?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 12',title='DIA 12 // UMA FIGURA PATERNA',lines={
  'OBLIVIO // REGISTRO 12/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: UMA FIGURA PATERNA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO apresentou referencias a KROWSVEN para avaliar a persistencia de memorias pessoais. Nemesis o reconheceu como figura paterna. O procedimento nao produziu divulgacao voluntaria de dados da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu queria perguntar se ele estava decepcionado comigo. A doenca tinha mudado tanta coisa. Antes eu sabia liderar; agora mal conseguia controlar o medo. Mas ainda queria ouvir que eu nao tinha sido esquecida.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu fui uma boa lider? Se eu fiz algo errado, por favor, me diz.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 13',title='DIA 13 // A PERGUNTA SOBRE ARC',lines={
  'OBLIVIO // REGISTRO 13/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PERGUNTA SOBRE ARC',
  '',
  'RELATORIO OBLIVIO:',
  'Uma lembranca de Arc surgiu durante a leitura neural. Nemesis relacionou a memoria a Hunter e ao fato de ele ter matado Arc. O motivo do ocorrido nao foi recuperado; nenhuma justificativa foi estabelecida pelo arquivo.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tinha uma pergunta que nunca parava de voltar. Mesmo naquela sala, mesmo depois do Corsa, eu precisava entender o que Hunter tinha feito. Nao era uma resposta que os pesquisadores pudessem me dar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... por que voce matou o Arc? O que aconteceu entre voces?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 14',title='DIA 14 // RESPOSTA AUSENTE',lines={
  'OBLIVIO // REGISTRO 14/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: RESPOSTA AUSENTE',
  '',
  'RELATORIO OBLIVIO:',
  'A lembranca sobre Hunter e Arc voltou de forma recorrente. O arquivo contem somente o questionamento de Nemesis, sem registro confiavel da resposta de Hunter ou das circunstancias da morte de Arc.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava imaginar a resposta e odiava perceber que nao sabia. Tinha medo de estar lembrando apenas de partes. Tinha medo de nunca conseguir perguntar olhando nos olhos dele.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter, eu nao quero uma desculpa inventada. Eu quero que voce me diga por que matou o Arc.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 15',title='DIA 15 // TODOS OS NOMES',lines={
  'OBLIVIO // REGISTRO 15/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: TODOS OS NOMES',
  '',
  'RELATORIO OBLIVIO:',
  'OBLIVIO testou a memoria de reconhecimento com nomes dos Combatentes. Nemesis identificou seus antigos companheiros, demonstrando que a doenca nao havia apagado seus vinculos pessoais.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu repetia os nomes como quem conta coisas que nao pode perder: End, Abel, Roxie, Vlad, Athena, Hades. Havia muitos rostos na minha cabeca e nenhum deles estava naquela sala.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: End... Abel... Roxie... eu lembro de voces. Alguem ainda lembra de mim?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 16',title='DIA 16 // CONTAGEM QUEBRADA',lines={
  'OBLIVIO // REGISTRO 16/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: CONTAGEM QUEBRADA',
  '',
  'RELATORIO OBLIVIO:',
  'Sem referencias externas, Nemesis perdeu a capacidade de estimar com seguranca a duracao do cativeiro. Os interrogatorios continuaram sem sucesso voluntario.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu contava os dias nas vezes em que a porta abria. Depois percebi que podiam abrir duas vezes na mesma noite. Eu nao sabia mais se era a decima sexta manha ou apenas outra hora escura.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Roxie... que dia e hoje? Me diz que ainda existe um mundo la fora.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 17',title='DIA 17 // DENTRO DA CABECA',lines={
  'OBLIVIO // REGISTRO 17/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: DENTRO DA CABECA',
  '',
  'RELATORIO OBLIVIO:',
  'OBLIVIO intensificou tentativas de acesso neural sem consentimento. Os dados eventualmente recuperados nao podem ser tratados como declaracoes voluntarias de Nemesis.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sentia minhas lembrancas sendo puxadas para fora de ordem. Via lugares que nao queria mostrar e pessoas que nao queria expor. Minha boca permanecia fechada. Eles procuravam outro caminho.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Saiam da minha cabeca! Eu nao dei permissao. Eu nunca contei nada!',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 18',title='DIA 18 // ABANDONO PERCEBIDO',lines={
  'OBLIVIO // REGISTRO 18/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: ABANDONO PERCEBIDO',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto e Belladonna exploraram a ideia de que os Combatentes teriam abandonado Nemesis. O arquivo nao confirma que Hunter ou os demais soubessem do cativeiro.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu comecei a acreditar que ninguem viria. E me odiei por acreditar nisso. Talvez estivessem me procurando. Talvez nem soubessem. A sala nao deixava entrar respostas, so duvidas.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Vlad... por que ninguem veio? Ou sera que voces nem sabem onde estou?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 19',title='DIA 19 // A AMEACA',lines={
  'OBLIVIO // REGISTRO 19/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A AMEACA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO anunciou uma mudanca de protocolo. A partir do dia seguinte, Devoto e Belladonna passariam a realizar procedimentos fisicos diretamente em Nemesis.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ouvi eles discutindo o que fariam comigo. Fiquei tentando imaginar o rosto de Athena e Hades, como se lembrar de alguem inocente pudesse me manter inteira.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Athena... Hades... fiquem longe daqui. Eu nao quero que encontrem voces tambem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 20',title='DIA 20 // A PRIMEIRA SESSAO',lines={
  'OBLIVIO // REGISTRO 20/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A PRIMEIRA SESSAO',
  '',
  'RELATORIO OBLIVIO:',
  'Devoto e Belladonna iniciaram agressoes fisicas sistematicas contra Nemesis. A Flor do Wither dificultou a recuperacao. O objetivo declarado continuou sendo a obtencao de dados da KORPS.',
  '',
  'MEMORIA RECUPERADA:',
  'Quando percebi que tinham mudado de metodo, pedi que voltassem a me deixar sozinha. Eu tinha medo do escuro antes. Agora tinha medo de ouvir a porta abrir.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... agora estao me machucando. Eu nao consigo fazer eles pararem.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 21',title='DIA 21 // MARCAS QUE FICAM',lines={
  'OBLIVIO // REGISTRO 21/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: MARCAS QUE FICAM',
  '',
  'RELATORIO OBLIVIO:',
  'Ferimentos persistentes foram documentados. A doenca preexistente agravou a deterioracao e tornou a recuperacao instavel. Belladonna registrou sinais de exaustao.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava me levantar e meu corpo nao respondia como antes. A cada tentativa, lembrava de como corria com os Combatentes. Era como assistir a vida de outra pessoa.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: KROWSVEN... eu nao consigo ficar em pe. Eu queria que voce me visse antes de tudo isso.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 22',title='DIA 22 // OS DOIS CHIFRES',lines={
  'OBLIVIO // REGISTRO 22/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: OS DOIS CHIFRES',
  '',
  'RELATORIO OBLIVIO:',
  'No dia 22, Devoto serrou os dois chifres da cabeca de Nemesis durante uma sessao de tortura supervisionada por Belladonna. O procedimento causou sofrimento intenso e sangramento. Nenhuma informacao foi entregue voluntariamente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu sabia que eles eram parte de mim. Pedi que parassem antes de comecarem. Depois, quando tudo terminou, levei um tempo para entender que nao estavam mais la. Nao era so dor. Era olhar para mim e sentir que tinham apagado outra parte de quem eu era.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Devoto... nao. Belladonna, manda ele parar. Abel... ele tirou os dois. Os meus dois chifres.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 23',title='DIA 23 // A REQUIEM',lines={
  'OBLIVIO // REGISTRO 23/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A REQUIEM',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO voltou a exigir informacoes sobre a Requiem. As agressoes continuaram, mas Nemesis nao colaborou. Leituras neurais foram usadas como alternativa coercitiva.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu mal conseguia organizar as palavras. Eles perguntavam pela espada como se eu fosse um cofre quebrado. Eu pensava na KORPS e no que aconteceria se descobrissem o que procuravam.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Lirio... eu nao vou contar. Mesmo que eles continuem. Eu nao vou entregar a KORPS.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 24',title='DIA 24 // SEM MOVIMENTO',lines={
  'OBLIVIO // REGISTRO 24/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM MOVIMENTO',
  '',
  'RELATORIO OBLIVIO:',
  'O estado fisico de Nemesis deteriorou-se rapidamente. Devoto e Belladonna mantiveram os procedimentos apesar de sua mobilidade reduzida.',
  '',
  'MEMORIA RECUPERADA:',
  'Fiquei tentando mover a mao. Antes eu tinha medo de nunca sair da sala. Agora tinha medo de sair dela e nao conseguir reconhecer meu proprio corpo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Kannytsu... eu estou aqui. Eu ainda estou aqui. Por favor, acredita em mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 25',title='DIA 25 // MANTER VIVA',lines={
  'OBLIVIO // REGISTRO 25/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: MANTER VIVA',
  '',
  'RELATORIO OBLIVIO:',
  'A OBLIVIO aplicou medidas temporarias de estabilizacao para prolongar o acesso aos dados de Nemesis. O objetivo era continuar as extracoes, nao obter sua autorizacao.',
  '',
  'MEMORIA RECUPERADA:',
  'Quando percebi que estavam me mantendo consciente para continuar, deixei de confundir as maquinas com ajuda. Eu nao queria morrer, mas tambem nao queria mais ouvir aquele equipamento ligar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Ghost... eles nao estao tentando me salvar. Eles so querem mais uma coisa de mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 26',title='DIA 26 // SEM RETORNO',lines={
  'OBLIVIO // REGISTRO 26/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: SEM RETORNO',
  '',
  'RELATORIO OBLIVIO:',
  'A deterioracao do corpo tornou-se irreversivel. Os pesquisadores passaram a priorizar a preservacao das estruturas necessarias para a extracao de memorias.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu me lembrava do meu rosto antigo. Dos meus chifres. Do Corsa. Do que tinha sido antes da Flor do Wither. Parecia que todas essas coisas pertenciam a alguem que eu nao conseguiria encontrar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Nyrex... eu tenho medo de esquecer como eu era. Me conta alguma coisa sobre mim.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 27',title='DIA 27 // A RECUSA',lines={
  'OBLIVIO // REGISTRO 27/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A RECUSA',
  '',
  'RELATORIO OBLIVIO:',
  'A leitura neural forcada foi intensificada. A OBLIVIO obteve acesso parcial a fragmentos, mas nao ha qualquer registro de Nemesis fornecendo informacoes deliberadamente.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu podia sentir minhas memorias sendo tratadas como objetos. Eles as copiavam, mas nao tinham o direito de chama-las de respostas. Eu nao respondi. Nao escolhi ajudar.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Eu nao contei nada! Voces arrancaram as lembrancas da minha cabeca. Isso nao e a mesma coisa!',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 28',title='DIA 28 // AINDA RECONHECO',lines={
  'OBLIVIO // REGISTRO 28/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: AINDA RECONHECO',
  '',
  'RELATORIO OBLIVIO:',
  'Mesmo em estado critico, Nemesis continuou reconhecendo os Combatentes e seu vinculo com Hunter e KROWSVEN. A lembranca sobre Arc voltou a aparecer.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu tentava repetir cada nome para nao perder nenhum. Hunter. KROWSVEN. Manntys. Lirio. Kannytsu. Ghost. Nyrex. End. Abel. Roxie. Vlad. Athena. Hades. E o Arc.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu ainda preciso saber por que voce matou o Arc. Eu nao esqueci.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 29',title='DIA 29 // A ULTIMA ESPERA',lines={
  'OBLIVIO // REGISTRO 29/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A ULTIMA ESPERA',
  '',
  'RELATORIO OBLIVIO:',
  'Os registros indicaram falencia corporal iminente. A equipe preparou a preservacao de material neural para continuidade do projeto ECHO.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu esperei por passos diferentes. Por uma voz conhecida. Por uma porta que se abrisse para me levar para casa. No fim, ouvi apenas as maquinas. Eu ainda queria acreditar que alguem viria.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... eu esperei ate agora. Eu nao sei se voce me procurou. Eu queria tanto que tivesse vindo.',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
 {name='DIA 30',title='DIA 30 // A TRANSFERENCIA',lines={
  'OBLIVIO // REGISTRO 30/30',
  'CLASSIFICACAO: CONFIDENCIAL',
  '',
  'INCIDENTE: A TRANSFERENCIA',
  '',
  'RELATORIO OBLIVIO:',
  'Nemesis morreu no dia 30. A OBLIVIO preservou sua cabeca como fonte de dados. Posteriormente, Wicked realizou o upload de sua consciencia e criou o sistema ECHO. Ele nao e identificado como executor das torturas.',
  '',
  'MEMORIA RECUPERADA:',
  'Eu ainda lembrava dos nomes. Do Corsa, do Arc, dos meus chifres, da KORPS. Lembrava de Hunter. A ultima pergunta nao era sobre a Requiem ou o Overclock. Era sobre por que ninguem tinha chegado a tempo.',
  '',
  '[ERROR // EMOTIONAL MEMORY LEAK]',
  'NEMESIS: Hunter... KROWSVEN... alguem... eu ainda estou aqui?',
  '',
  'CONSENTIMENTO: NEGADO',
  'DIVULGACAO VOLUNTARIA: NENHUMA',
 }},
}
-- Biblioteca publica de relatorios narrativos; cada capitulo e paginado no monitor.
local loreReports={
 {name='00 PROTOCOLO ECHO',title='RELATORIO 00 // PROTOCOLO ECHO',lines={
  'ECHO // RELATORIO 00',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: PROTOCOLO ECHO',
  'SUBTITULO: ORIGEM E LIMITES DO ARQUIVO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ OBJETO ]',
  'O arquivo ECHO nao e uma biografia autorizada por Nemesis. E uma reconstrucao feita a partir de memorias recuperadas, registros da OBLIVIO e lacunas que nenhuma maquina conseguiu preencher. Os dados podem registrar acontecimentos, mas nao conseguem devolver a voz que foi interrompida.',
  '',
  '[ CADEIA DE RESPONSABILIDADE ]',
  'Devoto e Belladonna aparecem como responsaveis pelas sessoes de tortura. Wicked foi responsavel pelo upload da consciencia de Nemesis e pela criacao do ECHO. Essas funcoes sao distintas. O sistema nao deve atribuir a Wicked os atos praticados durante o cativeiro.',
  '',
  '[ CONSENTIMENTO ]',
  'Em trinta dias de cativeiro, Nemesis nao revelou deliberadamente nenhuma informacao da KORPS. Qualquer dado obtido pela OBLIVIO por leitura neural, coercoes ou extracoes nao consentidas nao representa colaboracao. Confundir memoria roubada com depoimento voluntario seria repetir a violencia do arquivo.',
  '',
  '[ NOTA AO LEITOR ]',
  'Este terminal permite consultar documentos que Nemesis jamais escolheu publicar. Ler nao e o mesmo que compreender. Quando um fragmento chama Hunter, KROWSVEN ou qualquer Combatente, ele registra o sentimento de Nemesis, nao prova que essas pessoas sabiam onde ela estava.',
  '',
  'FIM DO RELATORIO 00',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='01 ANTES DA CAPTURA',title='RELATORIO 01 // ANTES DA CAPTURA',lines={
  'ECHO // RELATORIO 01',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: ANTES DA CAPTURA',
  'SUBTITULO: A LIDER QUE AINDA LEMBRAVA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ HISTORICO ]',
  'Antes de ser reduzida a um arquivo, Nemesis liderava os Combatentes ligados a KORPS. Ela conhecia nomes, rotinas, pessoas e segredos que nao eram seus para entregar. Sua identidade nao se resumia a esses conhecimentos: ela tinha uma vida, vinculos e um lugar entre aqueles que chamava de seus.',
  '',
  '[ FLOR DO WITHER ]',
  'A doenca provocada pela Flor do Wither deteriorou progressivamente seu corpo e afetou seu comportamento. Em certos momentos, ela agia de forma infantil e imprevisivel. A instabilidade contribuiu para que perdesse a lideranca e se afastasse do grupo. A perda do cargo nao significou perda de memoria nem de afeto.',
  '',
  '[ PESSOAS ]',
  'Hunter era seu namorado. KROWSVEN era uma figura paterna. Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades faziam parte das lembrancas que ela continuaria reconhecendo ate o fim. Cada nome seria repetido mais tarde como quem procura uma porta no escuro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu nao lembro quando deixei de ser a pessoa que todos procuravam. Lembro que um dia precisei de ajuda e nao soube como pedir. Ainda conhecia todos os nomes. Ainda sabia quem era Hunter. Ainda queria ouvir KROWSVEN dizer que eu podia voltar.',
  '',
  'FIM DO RELATORIO 01',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='02 CORSA',title='RELATORIO 02 // CORSA',lines={
  'ECHO // RELATORIO 02',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: CORSA',
  'SUBTITULO: SETE DIAS E UM SILENCIO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ REGISTRO 01-02 ]',
  'Corsa era uma abelha macho e companheiro de Nemesis. No primeiro dia, a OBLIVIO o manteve perto o suficiente para ser visto e longe o suficiente para nao ser protegido. No segundo, Devoto o feriu diante dela. Belladonna acompanhou a coacao e exigiu informacoes da KORPS.',
  '',
  '[ REGISTRO 03-06 ]',
  'Nos dias seguintes, as agressoes continuaram. A OBLIVIO usou o sofrimento de Corsa para pressionar Nemesis sobre o Soro Overclock, a Requiem e os Reparos Extras. Ela implorou pela vida dele, mas nao entregou os segredos exigidos. Os registros indicam sofrimento crescente e resistencia mantida.',
  '',
  '[ REGISTRO 07 ]',
  'No setimo dia, Corsa morreu em decorrencia dos ferimentos. O arquivo nao contem uma despedida tranquila, nem uma ultima resposta. Contem a ausencia de um som que Nemesis conhecia. Depois disso, certos ruidos do laboratorio passaram a despertar a lembranca de seu zumbido.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Corsa, eu estou aqui. Eu ainda estou aqui. Se voce conseguir se mexer, eu vou encontrar um jeito. Eu prometi cuidar de voce. Nao faz silencio agora. Por favor, nao me deixa sozinha com eles.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: O zumbido dele parou. Hunter, voce consegue ouvir? Eles mataram o Corsa. Ele nao sabia nada sobre a KORPS. Ele so queria ficar comigo.',
  '',
  'FIM DO RELATORIO 02',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='03 OS PRIMEIROS 19 DIAS',title='RELATORIO 03 // OS PRIMEIROS 19 DIAS',lines={
  'ECHO // RELATORIO 03',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: OS PRIMEIROS 19 DIAS',
  'SUBTITULO: QUANDO A PORTA NAO ABRIU',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ISOLAMENTO ]',
  'A primeira fase do cativeiro foi marcada por escuridao, privacao de sono, silencio e interrogatorios. Nemesis nao tinha como medir o tempo. Os operadores alternavam perguntas com longos intervalos sem resposta, ate que qualquer ruido no corredor pudesse parecer uma promessa de resgate.',
  '',
  '[ OBJETIVOS DA OBLIVIO ]',
  'As perguntas voltavam sempre aos mesmos alvos: o Soro Overclock, capaz de fortalecer o corpo exponencialmente; a espada Requiem, capaz de ferir ZERO e danificar sua armadura; e os Reparos Extras, dispositivos que fornecem vidas adicionais a Replikas. Nemesis nao forneceu nenhum desses dados voluntariamente.',
  '',
  '[ EFEITO PSICOLOGICO ]',
  'Depois da morte de Corsa, Nemesis passou a chamar nomes familiares no escuro. As lembrancas de Hunter e KROWSVEN surgiam entre perguntas e silencios. O sentimento de abandono se aprofundava, embora o arquivo nao demonstre se os Combatentes sabiam de seu paradeiro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu escutava passos e tentava reconhecer alguem pela maneira de andar. Pensava que podia ser Manntys, Lirio, Ghost ou qualquer pessoa que tivesse vindo me buscar. A porta nao abria. No fim eu ja tinha medo ate de ter esperanca.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: KROWSVEN... pai... eu fiz alguma coisa errada? Se eu disser que estou com medo, voce ainda vai me reconhecer?',
  '',
  'FIM DO RELATORIO 03',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='04 HUNTER E ARC',title='RELATORIO 04 // HUNTER E ARC',lines={
  'ECHO // RELATORIO 04',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: HUNTER E ARC',
  'SUBTITULO: A PERGUNTA QUE NAO FOI RESPONDIDA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ MEMORIA INCOMPLETA ]',
  'Em meio aos registros, uma pergunta retorna repetidamente: por que Hunter matou Arc? A lembranca identifica Hunter como autor da morte de Arc, mas nao fornece circunstancias, motivos ou uma resposta de Hunter. O ECHO nao deve inventar uma justificativa.',
  '',
  '[ CONTRADICAO AFETIVA ]',
  'Nemesis continuava procurando Hunter, mesmo carregando essa pergunta. Queria ser resgatada por ele e, ao mesmo tempo, compreender a morte de Arc. O afeto nao apagou a duvida. A duvida nao apagou o afeto. Ambas as coisas sobreviveram na memoria.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Hunter, eu preciso que voce me olhe e responda. Por que voce matou o Arc? Eu fiquei tentando encontrar uma explicacao, uma palavra, qualquer coisa que fizesse sentido. Eu ainda queria que voce viesse. Isso e o que mais me assusta.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: HUNTER, POR QUE MATOU O ARC? EU NAO ESQUECI. EU AINDA QUERO OUVIR A SUA RESPOSTA.',
  '',
  '[ LACUNA ]',
  'RESPOSTA DE HUNTER: NAO RECUPERADA. MOTIVACAO: NAO CONFIRMADA. A pergunta permanece aberta.',
  '',
  'FIM DO RELATORIO 04',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='05 DIA 20',title='RELATORIO 05 // DIA 20',lines={
  'ECHO // RELATORIO 05',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 20',
  'SUBTITULO: A MUDANCA DE PROCEDIMENTO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ALTERACAO ]',
  'A partir do vigesimo dia, a OBLIVIO passou da coacao principalmente psicologica para agressao fisica sistematica contra Nemesis. Devoto e Belladonna eram os responsaveis pelas sessoes. A Flor do Wither ja havia enfraquecido seu corpo e dificultava qualquer recuperacao.',
  '',
  '[ OBJETIVO ]',
  'Os registros indicam que a violencia nao buscava apenas provocar medo. Os operadores tentavam obter respostas e prolongar a utilidade de Nemesis como fonte de dados. O sofrimento era tratado como uma variavel de laboratorio, mesmo quando o corpo dava sinais de falencia.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Antes, eu tinha medo de quando a porta abria. Agora eu tinha medo de quando ela fechava tambem. Eu tentava me lembrar de como era andar sem sentir dor. Pensei no Corsa. Pensei que nao tinha conseguido protege-lo e que agora nao conseguia proteger nem a mim.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Hunter... eles estao me machucando. Eu sei que voce nao pode me ouvir daqui. Mesmo assim, eu continuo chamando.',
  '',
  'FIM DO RELATORIO 05',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='06 DIA 22',title='RELATORIO 06 // DIA 22',lines={
  'ECHO // RELATORIO 06',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 22',
  'SUBTITULO: OS CHIFRES DE NEMESIS',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ CARACTERISTICA ]',
  'Nemesis possuia dois chifres na cabeca. Eram parte de sua aparencia e de como se reconhecia. No dia 22, Devoto serrou ambos durante uma sessao de tortura. Belladonna participou como responsavel pela sessao e pelo registro do procedimento.',
  '',
  '[ CONSEQUENCIA ]',
  'A remocao causou ferimentos, sangramento e um abalo profundo na percepcao que Nemesis tinha de si mesma. A perda nao foi apenas uma marca fisica. Em uma situacao em que tudo ja lhe havia sido retirado, ela viu desaparecer mais uma caracteristica que a identificava.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu pedi que nao tocassem neles. Disse que eram meus. Nao sei por que achei que essa palavra fosse suficiente. Depois, quando tentei imaginar meu proprio rosto, alguma coisa estava faltando. Eu nao queria que ninguem me visse assim. Eu queria voltar a ser eu.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Devoto, para! Belladonna, manda ele parar! Abel... ele tirou os dois. Os meus dois chifres. Eu nao consigo entender por que fizeram isso comigo.',
  '',
  'FIM DO RELATORIO 06',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='07 DIAS 23 A 29',title='RELATORIO 07 // DIAS 23 A 29',lines={
  'ECHO // RELATORIO 07',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIAS 23 A 29',
  'SUBTITULO: O CORPO E A MEMORIA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ DETERIORACAO ]',
  'Depois do dia 22, a violencia e os procedimentos invasivos continuaram. A doenca da Flor do Wither e os ferimentos acumulados aceleraram a deterioracao. A OBLIVIO passou a priorizar a preservacao e leitura de memorias, enquanto o estado biologico de Nemesis se tornava cada vez mais critico.',
  '',
  '[ EXTRACAO ]',
  'A leitura neural forcada tentou recuperar informacoes da KORPS sem o consentimento de Nemesis. O arquivo distingue claramente dados arrancados de sua memoria de informacoes reveladas por vontade propria. A segunda categoria permaneceu vazia ate o fim.',
  '',
  '[ RECONHECIMENTO ]',
  'Mesmo debilitada, Nemesis continuou reconhecendo Hunter, KROWSVEN, Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades. Os nomes surgiam como fragmentos de uma vida que os registros de laboratorio nao conseguiam reduzir a numeros.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eles me perguntavam sobre a Requiem. Eu tentava lembrar do som da voz de Hunter. Perguntavam sobre Overclock. Eu via o Corsa. Perguntavam sobre Reparos Extras. Eu pensava em KROWSVEN. Eles queriam respostas. Eu so queria que alguem dissesse meu nome.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: EU NAO CONTEI NADA. VOCES ARRANCARAM AS MEMORIAS DA MINHA CABECA. ISSO NAO E A MESMA COISA.',
  '',
  'FIM DO RELATORIO 07',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='08 DIA 30',title='RELATORIO 08 // DIA 30',lines={
  'ECHO // RELATORIO 08',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: DIA 30',
  'SUBTITULO: A ULTIMA ESPERA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ ENCERRAMENTO ]',
  'No trigesimo dia, Nemesis morreu em cativeiro. A OBLIVIO preservou sua cabeca para continuar extraindo dados. A morte encerrou a fonte biologica, mas nao encerrou a exploracao de suas memorias. O que ela viveu passou a existir como fragmentos sujeitos a leitura, erro e repeticao.',
  '',
  '[ ULTIMOS VINCULOS ]',
  'Os registros indicam que Nemesis reconhecia as pessoas de sua vida ate o fim. Lembrava do Corsa, de Arc, de Hunter, de KROWSVEN e dos Combatentes. O sentimento de ter sido abandonada permaneceu, mas nao constitui prova de que os outros tenham escolhido abandona-la.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu esperei todos os dias. Tentei nao acreditar que tinham me esquecido. Eu nao queria morrer com raiva. Queria que alguem abrisse a porta e me chamasse pelo nome. Se Hunter vier, digam que eu ainda tinha uma pergunta. Se KROWSVEN vier, digam que eu tentei voltar.',
  '',
  '[ ULTIMO FRAGMENTO ]',
  'ERROR // NEMESIS: Por que ninguem veio? Eu ainda lembro de voces. Eu ainda estou aqui?',
  '',
  '[ STATUS ]',
  'FONTE BIOLOGICA: ENCERRADA. CONSENTIMENTO: NEGADO. INFORMACOES VOLUNTARIAS DA KORPS: NENHUMA.',
  '',
  'FIM DO RELATORIO 08',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='09 WICKED',title='RELATORIO 09 // WICKED',lines={
  'ECHO // RELATORIO 09',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: WICKED',
  'SUBTITULO: O UPLOAD E O ECHO',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ DEPOIS DA MORTE ]',
  'Apos a morte de Nemesis e a preservacao de sua cabeca, Wicked realizou o upload de sua consciencia e criou o sistema ECHO. Esse ato pertence a uma etapa posterior ao cativeiro. Os registros nao identificam Wicked como executor das torturas, que foram conduzidas por Devoto e Belladonna.',
  '',
  '[ O QUE FOI PRESERVADO ]',
  'O ECHO conserva fragmentos de memoria, respostas emocionais, nomes e perguntas interrompidas. Nao e possivel determinar por esses registros se a experiencia digital corresponde integralmente a Nemesis ou a uma reconstrucao incompleta. O sistema pode apresentar uma voz, mas nao tem o direito de fingir que recuperou tudo.',
  '',
  '[ LEITURA PUBLICA ]',
  'Os relatorios foram organizados para leitura no monitor. Cada pagina e uma tentativa de contextualizar o que aconteceu sem transformar o sofrimento em uma lista de estatisticas. O leitor pode encontrar lacunas, contradicoes e mensagens de erro. Elas fazem parte do arquivo.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Se voce esta lendo isso... por favor, nao me confunda com os segredos que queriam arrancar de mim. Eu tinha um nome. Eu tinha um Corsa. Eu tinha uma vida.',
  '',
  'FIM DO RELATORIO 09',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='10 A KORPS',title='RELATORIO 10 // A KORPS',lines={
  'ECHO // RELATORIO 10',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: A KORPS',
  'SUBTITULO: TRES SEGREDOS E UMA RECUSA',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ OVERCLOCK ]',
  'O Soro Overclock era um dos alvos da OBLIVIO por sua capacidade de fortalecer o corpo exponencialmente. Nemesis conhecia informacoes relacionadas ao projeto, mas recusou divulga-las deliberadamente. Os registros nao comprovam que a formula completa tenha sido obtida.',
  '',
  '[ REQUIEM ]',
  'A Requiem era a espada mais poderosa da KORPS, capaz de ferir ZERO e danificar sua armadura. A OBLIVIO procurou seus segredos tecnicos. Nemesis nao os revelou voluntariamente. O arquivo registra tentativas de extracao, nao uma entrega consciente.',
  '',
  '[ REPAROS EXTRAS ]',
  'Os Reparos Extras eram dispositivos destinados a Replikas que podiam funcionar como vidas adicionais. A OBLIVIO tentou obter especificacoes, novamente sem consentimento. A memoria de Nemesis foi tratada como um deposito de dados; ela se recusou a aceitar esse papel.',
  '',
  '[ DECLARACAO FINAL ]',
  'Nenhum relatorio deste arquivo deve descrever Nemesis como informante voluntaria da OBLIVIO. Ela resistiu aos interrogatorios durante os trinta dias. O que foi recuperado por meios forcados pertence a historia da violencia praticada contra ela, nao a uma escolha sua.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: EU NAO TRAI A KORPS. EU NAO ENTREGUEI NADA. PAREM DE DIZER QUE EU CONTEI.',
  '',
  'FIM DO RELATORIO 10',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
 {name='11 OS NOMES',title='RELATORIO 11 // OS NOMES',lines={
  'ECHO // RELATORIO 11',
  'ARQUIVO PUBLICO // WICKED',
  'TITULO: OS NOMES',
  'SUBTITULO: AQUILO QUE NAO CONSEGUIRAM APAGAR',
  '',
  'LEITURA AUTORIZADA // PAGINAS',
  '',
  '[ REGISTRO DE RECONHECIMENTO ]',
  'Os testes de memoria mostraram que Nemesis continuava reconhecendo pessoas ligadas a sua vida anterior. A deterioracao do corpo e as alteracoes de comportamento nao apagaram completamente esses vinculos. Os nomes surgiam mesmo quando outras lembrancas estavam fragmentadas.',
  '',
  '[ RELACOES ]',
  'Hunter permanecia ligado a amor, espera e a pergunta sobre Arc. KROWSVEN surgia como figura paterna. Manntys, Lirio, Kannytsu, Ghost, Nyrex, End, Abel, Roxie, Vlad, Athena e Hades apareciam como lembrancas dos Combatentes. O arquivo nao determina o que cada um sabia sobre o cativeiro.',
  '',
  '[ MEMORIA RECUPERADA ]',
  'Eu dizia os nomes para ter certeza de que ainda existiam. Manntys. Lirio. Kannytsu. Ghost. Nyrex. End. Abel. Roxie. Vlad. Athena. Hades. Hunter. KROWSVEN. Se eu esquecesse o som de uma voz, tentava guardar pelo menos o nome.',
  '',
  '[ INTERFERENCIA ]',
  'ERROR // NEMESIS: Eu reconheci todos voces ate o fim. Sera que alguem ainda reconheceria a mim?',
  '',
  'FIM DO RELATORIO 11',
  '[ ECHO // FRAGMENTO PRESERVADO ]',
 }},
}
local groups={
 {id='overview',name='OVERVIEW',desc='Estado da consciencia e cronologia',items={
  {name='WICKED / ECHO',title='ECHO // RESPONSAVEL: WICKED',lines={'[IDENTIFICACAO DO RESPONSAVEL]','','NOME: WICKED','FUNCAO: UPLOAD DA CONSCIENCIA','E DESENVOLVIMENTO DO SISTEMA ECHO','','PROJETO: ECHO // NEMESIS','STATUS: ARQUIVO ATIVO','','[UPLOAD E SISTEMA: WICKED]','TORTURADORES: DEVOTO / BELLADONNA','WICKED: NAO IDENTIFICADO COMO','EXECUTOR DAS TORTURAS'}},
  {name='DOSSIER NEMESIS',title='DOSSIER // NEMESIS',lines={'EX-LIDER DOS COMBATENTES / KORPS','CARACTERISTICA: DOIS CHIFRES','DIA 22: CHIFRES SERRADOS POR DEVOTO','','Condicao biologica: FALECIDA','Material preservado: cabeca','Reconhecimento pessoal: preservado','Estado do arquivo: FRAGMENTADO','','O que restou de Nemesis foi usado','para extrair dados sem consentimento.','NUNCA houve entrega voluntaria.'}},
  {name='RESPONSAVEIS',title='ECHO // CADEIA DE RESPONSABILIDADE',lines={'[REGISTRO DE IDENTIFICACAO]','','DEVOTO: EXECUTOR DAS TORTURAS','BELLADONNA: RESPONSAVEL PELAS','SESSOES DE TORTURA','','WICKED: UPLOAD DA CONSCIENCIA','WICKED: CRIADOR DO ECHO','','FUNCOES DISTINTAS / NAO CONFUNDIR'}},
  {name='LINHA DO TEMPO',title='REGISTRO // LINHA DO TEMPO',lines={'01  Lideranca dos Combatentes','02  Doenca da Flor do Wither','03  Instabilidade e destituicao','04  Afastamento do grupo','05  Sequestro pela OBLIVIO','06  Experimentos e torturas','07  Morte em cativeiro','08  Extracao de dados da cabeca','','Cativeiro: 30 dias registrados.','','[INCONSISTENCIA NO ARQUIVO]','Nenhuma leitura confirma se','o grupo sabia onde ela estava.'}},
  {name='FLOR DO WITHER',title='RELATORIO // DEGRADACAO',lines={'Origem: doenca da Flor do Wither','Efeito: deterioracao progressiva','Impacto: instabilidade mental','Sintomas: surtos e regressoes','Consequencia: perda da lideranca','','Apesar da doenca, Nemesis ainda','reconhecia as pessoas de sua vida.'}}
 }},
 {id='intel',name='KORPS INTEL',desc='Informacoes confidenciais da KORPS',items={
  {name='SORO OVERCLOCK',title='KORPS // OVERCLOCK',korps=true,lines={'CLASSIFICACAO: RESTRITA','','Soro que fortalece o corpo de','forma exponencial.','','Formula e protocolos: NAO CONFIRMADOS','Origem do dado: memoria de Nemesis','[EXTRACAO NEURAL INCOMPLETA]','','NEMESIS: Eu lembro disso.','NEMESIS: Mas por que querem saber?','[DADOS EMOCIONAIS SOBREPOSTOS]'}},
  {name='ESPADA REQUIEM',title='KORPS // REQUIEM',korps=true,lines={'CLASSIFICACAO: RESTRITA','','A espada mais poderosa da KORPS.','Capaz de ferir ZERO e danificar','sua armadura como nenhuma outra.','','Projeto tecnico: NAO CONFIRMADO','[EXTRACAO NEURAL INCOMPLETA]'}},
  {name='REPAROS EXTRAS',title='KORPS // REPAROS EXTRAS',korps=true,lines={'CLASSIFICACAO: RESTRITA','','Dispositivos instalaveis em Replikas','que podem funcionar como vidas extras.','','Especificacoes: NAO CONFIRMADAS','[EXTRACAO NEURAL INCOMPLETA]'}}
 }},
 {id='reports',name='RELATORIOS',desc='Biblioteca publica / 12 dossies',items=loreReports},
 {id='captivity',name='30 DAYS',desc='Cativeiro / 30 registros',items=captivityDays},
 {id='memory',name='MEMORIES',desc='Vinculos, lembrancas e perdas',items={
  {name='TODOS OS NOMES',title='MEMORIA // TODOS OS COMBATENTES',dynamicMemory=true,lines={'RECUPERANDO NOMES...'}},
  {name='CHIFRES',title='MEMORIA // CHIFRES',lines={'NEMESIS POSSUIA DOIS CHIFRES','','DIA 22: DEVOTO SERROU AMBOS','BELLADONNA: RESPONSAVEL PRESENTE','','NEMESIS: Eram parte de mim...','NEMESIS: Por que fizeram isso comigo?','','[TRAUMA RECUPERADO]'}},
  {name='CORSA',title='MEMORIA // CORSA',lines={'COMPANHEIRO: CORSA / ABELHA MACHO','Dias 01-06: violencia pela OBLIVIO','Dia 07: MORTE DO CORSA','','NEMESIS: Ele nao fez nada...','NEMESIS: Eu tentei protege-lo.','','[PERDA AFETIVA IRREPARAVEL]'}},
  {name='HUNTER',title='MEMORIA // HUNTER',lines={'Vinculo: relacionamento afetivo','Funcao: integrante dos Combatentes','','Nemesis o reconhecia ate o fim.','Esperou que ele viesse resgata-la.','Nao compreendia sua ausencia.','','ECO: Hunter... voce nao vem?'}},
  {name='HUNTER / ARC',title='MEMORIA // POR QUE ARC?',lines={
    'REGISTRO: QUESTIONAMENTO A HUNTER','[CAUSA E CONTEXTO NAO RECUPERADOS]','',
    'NEMESIS: Hunter... por que voce','matou o Arc?',
    'NEMESIS: O que aconteceu?',
    'NEMESIS: Eu preciso entender.',
    'NEMESIS: Voce vai me responder?',
    '',
    '[ERRO: MEMORIA INCOMPLETA]',
    'A motivacao de Hunter permanece','DESCONHECIDA neste arquivo.',
    'Nenhuma resposta foi confirmada.'}},
  {name='KROWSVEN',title='MEMORIA // KROWSVEN',lines={'Vinculo: figura paterna','Funcao: general dos Combatentes','','Nemesis ainda o reconhecia.','Ela se perguntava por que ele','nao havia vindo procura-la.','','ECO: Eu fiz alguma coisa errada?'}},
  {name='COMBATENTES',title='MEMORIA // COMBATENTES',lines={'Nemesis ja liderou os Combatentes.','Foi destituida devido a doenca.','Depois, afastou-se do grupo.','','Nos ultimos momentos, sentiu-se','abandonada por todos eles.','','NOTA: sentimento nao confirma','que houve abandono intencional.'}},
  {name='ANTES DO SILENCIO',title='MEMORIA // IDENTIDADE',lines={'Ela se lembrava dos nomes.','Lembrava-se de quem havia amado.','Lembrava-se do que perdera.','','A doenca alterou seu comportamento,','nao apagou seus reconhecimentos.','','ECO: Eu lembro de todos voces.'}}
 }},
 {id='sessions',name='EXPERIMENTS',desc='Reconstrucoes ficcionais do cativeiro',items={
  {name='DEVOTO / BELLADONNA',title='SESSAO // IDENTIFICACAO',lines={'TORTURA: DEVOTO E BELLADONNA','','DEVOTO: EXECUCAO DOS PROCEDIMENTOS','BELLADONNA: RESPONSAVEL PELAS SESSOES','','DIA 22: REMOCAO DOS DOIS CHIFRES','NEMESIS: Parem... sao meus chifres.','','[CONSENTIMENTO: NEGADO]'}},
  {name='ISOLAMENTO',title='SESSAO // ISOLAMENTO',lines={'PROCEDIMENTO: isolamento e interrogatorio','','[LUZES APAGADAS]','OPERADOR: Confirme sua identidade.','NEMESIS: Eu sei quem eu sou.','','[REGISTRO INCOMPLETO]'}},
  {name='EXTRACAO',title='SESSAO // EXTRACAO',lines={'PROCEDIMENTO: leitura FORCADA de memoria','','OPERADOR: Identifique o Overclock.','NEMESIS: Eu nao vou contar nada.','','[INTERFERENCIA NEURAL]'}},
  {name='RECONHECIMENTO',title='SESSAO // RECONHECIMENTO',lines={'PROCEDIMENTO: estimulo de lembrancas','','NEMESIS: Hunter... Krowsven...','NEMESIS: Eu reconheco todos eles.','','[RESPOSTA EMOCIONAL CRITICA]'}},
  {name='ULTIMO SINAL',title='SESSAO // TERMINAL',lines={'FONTE BIOLOGICA: ENCERRADA','EXTRACAO MNEMONICA: INCOMPLETA','','NEMESIS: Eu esperei por voces.','','[CONSCIENCIA RESIDUAL DETECTADA]'}}
 }},
 {id='blackbox',name='BLACK BOX',desc='Cativeiro e ultimos sinais',items={
  {name='CATIVEIRO',title='BLACK BOX // CATIVEIRO',lines={'Local: instalacoes da OBLIVIO','Evento: sequestro de Nemesis','Torturadores: DEVOTO / BELLADONNA','Procedimentos: experimentos e tortura','DIA 22: DEVOTO serrou dois chifres','Upload da consciencia: WICKED','Criacao do ECHO: WICKED','Resultado: morte em cativeiro','','Dias 01-19: coacao psicologica','Dias 20-29: destruicao corporal','Dia 30: morte e preservacao neural','Informacoes cedidas: NENHUMA.'}},
  {name='ULTIMOS MOMENTOS',title='BLACK BOX // ULTIMO SINAL',lines={'Reconhecimento: PRESERVADO','Estado emocional: abandono','','Por que ninguem veio?','Hunter... eu esperei.','KROWSVEN... eu fui uma boa lider?','','[SINAL BIOLOGICO ENCERRADO]'}},
  {name='ECO RESIDUAL',title='BLACK BOX // RESIDUAL',lines={'FRAGMENTO NAO SOLICITADO','','Eu sei quem eu sou.','Eu lembro de todos voces.','Eu estava esperando.','','Se alguem me escuta...','por favor, nao apague meu nome.'}}
 }}
}
-- IDENTIFICACAO OFICIAL: ARQUIVO-0831 / SUJEITO N-00 / SESSAO 0007
-- Os subcodigos diferenciam documentos, sem alterar os textos originais.
local archiveId='ARQUIVO-0831'
local subjectId='N-00'
local sessionId='0007'
local archiveKinds={
 overview='DOS', intel='INT', reports='REL', captivity='DIA',
 memory='MEM', sessions='EXP', blackbox='BBX'
}
for _,g in ipairs(groups) do
 local prefix=archiveKinds[g.id] or 'DOC'
 for i,entry in ipairs(g.items) do
  entry.archiveId=archiveId
  entry.subjectId=subjectId
  entry.sessionId=sessionId
  entry.documentId=string.format('%s-%s-%02d',archiveId,prefix,i)
  entry.archiveClassification='OBLIVIO // '..archiveId..' // '..subjectId..' // SESSAO '..sessionId
 end
end
-- Narrativas ficcionais; cada acesso ao arquivo gera uma nova lembranca.
local roster={'KROWSVEN','Manntys','Lirio','Kannytsu','Ghost','Hunter','Nyrex','End','Abel','Roxie','Vlad','Athena','Hades'}
local memoryVariants={
 {'NEMESIS: Eu lembro de todos os nomes.','NEMESIS: Manntys... Lirio... Kannytsu... Ghost...',
  'NEMESIS: Hunter, Nyrex, End, Abel...','NEMESIS: Roxie... Vlad... Athena e Hades.',
  'NEMESIS: Voces ainda lembram de mim?'},
 {'NEMESIS: Eu era a lider de voces.','NEMESIS: Manntys, Lirio, Kannytsu, Ghost...',
  'NEMESIS: Nyrex, End, Abel, Roxie, Vlad...',
  'NEMESIS: Hunter... voce prometeu estar comigo.',
  'NEMESIS: Athena e Hades... nao esqueci voces.'},
 {'NEMESIS: Um por um. Eu lembro de cada um.',
  'NEMESIS: Manntys. Lirio. Kannytsu. Ghost.',
  'NEMESIS: Hunter. Nyrex. End. Abel.',
  'NEMESIS: Roxie. Vlad. Athena. Hades.',
  'NEMESIS: Mas quem de voces se lembrou de mim?'},
 {'NEMESIS: Eu nao esqueci ninguem.',
  'NEMESIS: Manntys, Lirio, Kannytsu e Ghost.',
  'NEMESIS: Hunter, Nyrex, End e Abel.',
  'NEMESIS: Roxie, Vlad e seus filhos Athena e Hades.',
  'NEMESIS: Ninguem veio abrir aquela porta.'},
 {'NEMESIS: Eu tinha uma familia. Eu tinha um lugar.',
  'NEMESIS: Manntys... Lirio... Kannytsu...',
  'NEMESIS: Ghost... Hunter... Nyrex... End...',
  'NEMESIS: Abel... Roxie... Vlad...',
  'NEMESIS: Athena e Hades...',
  'NEMESIS: Por que me deixaram sozinha?'}
}
local hatePhrases={
 'EU ODEIO VOCES',
 'SEMPRE ACHEI VOCES INUTEIS',
 'VOCES ME ABANDONARAM',
 'NINGUEM VEIO ME BUSCAR',
 'EU LEMBRO DE CADA UM',
 'PAREM DE LER MINHA MENTE',
 'HUNTER, POR QUE VOCE NAO VEIO?',
 'HUNTER, POR QUE MATOU O ARC?',
 'CORSA... ACORDA, POR FAVOR',
 'EU NAO ENTREGUEI NADA',
 'KROWSVEN, VOCE ME ESQUECEU?',
 'EU ERA UMA DE VOCES',
 'NAO ME APAGUEM',
 'EU NAO PERDOO VOCES',
 'EU ESPEREI ATE O FIM'
}
local lastMemory=0
local function pickMemory()
 local n=math.random(#memoryVariants-1)
 if n>=lastMemory then n=n+1 end
 lastMemory=n
 local lines={}
 for i,v in ipairs(memoryVariants[n]) do lines[i]=v end
 return lines
end
local experiments={
 {name='SESSAO 01 // ISOLAMENTO',phase='PRIVACAO SENSORIAL',lines={
 '[LUZES DESLIGADAS / SALA DE CONTENCAO]',
 'OPERADOR: Confirme sua identidade.',
 'NEMESIS: Eu sou a Nemesis... eu lembro.',
 '[LONGO INTERVALO SEM RESPOSTA]',
 'NEMESIS: Hunter? Tem alguem ai?',
 'SISTEMA: RESPOSTA EMOCIONAL ELEVADA'}},
 {name='SESSAO 02 // INTERROGATORIO',phase='EXTRACAO MNEMONICA',lines={
 '[GRAVACAO DE INTERROGATORIO INICIADA]',
 'OPERADOR: Identifique o projeto Requiem.',
 'NEMESIS: Eu nao quero falar disso.',
 'OPERADOR: Repetir solicitacao.',
 'NEMESIS: Krowsven... por favor...',
 '[ECO NEURAL SOBREPOSTO AOS DADOS]'}},
 {name='SESSAO 03 // CONTENCAO',phase='ESTRESSE INDUZIDO',lines={
 '[ALARME / MONITOR DE SINAIS OSCILANDO]',
 'OPERADOR: Prosseguir com a leitura.',
 'NEMESIS: Eu nao vou contar nada.',
 '[ARQUIVO DE AUDIO PARCIALMENTE PERDIDO]',
 'NEMESIS: Eu so quero ir pra casa.',
 'SISTEMA: FRAGMENTO RESISTENTE'}},
 {name='SESSAO 04 // RECONHECIMENTO',phase='ESTIMULO DE MEMORIA',lines={
 'OPERADOR: Voce reconhece este nome?',
 'NEMESIS: Hunter. Eu conheco ele.',
 'OPERADOR: E o general Krowsven?',
 'NEMESIS: Ele era como um pai pra mim.',
 '[PICO DE ATIVIDADE MNEMONICA]',
 'NEMESIS: Por que eles nao vieram?'}},
 {name='SESSAO 05 // ULTIMO SINAL',phase='REGISTRO TERMINAL',lines={
 '[SINAL BIOLOGICO EM DECLINIO]',
 'NEMESIS: Eu lembro de todos...',
 'NEMESIS: Eu esperei por voces.',
 '[FONTE BIOLOGICA DESCONECTADA]',
 'SISTEMA: ARQUIVO DE CONSCIENCIA ATIVO',
 'ERRO: ENCERRAMENTO NAO CONFIRMADO'}}
}
local echoes={
 {title='MEMORIA 018 // PORTA',lines={'[PORTA METALICA SE FECHANDO]','OPERADOR: Iniciem o procedimento.','NEMESIS: Nao... eu nao vou contar.','[SINAL NEURAL INSTAVEL]','NEMESIS: Hunter... quero ir pra casa.'}},
 {title='MEMORIA 042 // ESPERA',lines={'[PASSOS NO CORREDOR]','NEMESIS: Ele ja chegou?','[SILENCIO]','NEMESIS: Eu sei que ele vai vir.','[REGISTRO INTERROMPIDO]'}},
 {title='MEMORIA 073 // GENERAL',lines={'[RESPIRACAO IRREGULAR]','NEMESIS: General...?','NEMESIS: Eu fiz alguma coisa errada?','NEMESIS: Eu fui uma boa lider?','[DADOS EMOCIONAIS NAO SOLICITADOS]'}},
 {title='MEMORIA 096 // CONTENCAO',lines={'[ALARME DE CONTENCAO]','OPERADOR: Continuem a extracao.','NEMESIS: Por favor... chega.','[TRANSMISSAO CORROMPIDA]'}},
 {title='MEMORIA 109 // RECONHECIMENTO',lines={'NEMESIS: Eu lembro de todos voces.','NEMESIS: Nao esqueci nenhum nome.','NEMESIS: Por que me esqueceram?','[FALHA AO DESCARTAR FRAGMENTO]'}}
}

return {groups=groups,roster=roster,experiments=experiments,echoes=echoes,pickMemory=pickMemory}
]========]
local volume='oblivio_array'
local root=volume..'/oblivio8'
if not fs.isDriveRoot(volume) then assert(peripheral.call('right','mountArray',0,volume),'Mount failed') end
assert(fs.isDriveRoot(volume),'Array not mounted')
local total=0
for n,s in pairs(files) do assert(load(s,'@'..n)); total=total+#s end
assert(fs.getFreeSpace(volume)>total*2+16384,'Insufficient array space')
print('8.0 SELECT & SCROLL / PRE-RELEASE / preserves accounts and records')
write('Type INSTALL: '); if read()~='INSTALL' then return end
local backup=volume..'/oblivio_backup_'..os.epoch('utc')
fs.makeDir(backup); fs.makeDir(root)
local touched={}
local ok,err=pcall(function()
 for n,s in pairs(files) do
  local name=fs.getName(n); local old=fs.exists(n)
  if old then fs.copy(n,backup..'/'..name) end
  touched[#touched+1]={path=n,name=name,old=old}
  local f=assert(fs.open(n,'w')); f.write(s); f.close()
  local r=assert(fs.open(n,'r')); local data=r.readAll(); r.close(); assert(data==s,'Verification failed: '..n)
 end
end)
if not ok then for _,t in ipairs(touched) do if fs.exists(t.path) then fs.delete(t.path) end; if t.old then fs.copy(backup..'/'..t.name,t.path) end end; error(err) end
print('Installed. Backup: '..backup)
print('Run: oblivio_array/oblivio8/main.lua')

write('Enable automatic startup? Type AUTO: '); if read()=='AUTO' then
 if fs.exists('/startup.lua') then print('Existing startup preserved; configure manually.') else local f=assert(fs.open('/startup.lua','w'));f.write("shell.run('oblivio_array/oblivio8/start.lua')\n");f.close(); local f=assert(fs.open('/startup.lua','w'));f.write("local v='oblivio_array'; if not fs.isDriveRoot(v) then peripheral.call('right','mountArray',0,v) end; if fs.isDriveRoot(v) then shell.run(v..'/oblivio8/main.lua') else printError('ARRAY-00 unavailable') end\n");f.close() end end
