if not commands then error("Use um Command Computer.") end
local path="storage oblivio:letreiro pedido"
local sounds={
  [1]="block.end_portal.spawn",
  [2]="entity.enderman.teleport",
  [3]="entity.ender_dragon.growl",
  [4]="block.end_portal_frame.fill"
}
local glyph={
  ["0041"]="16a8",
  ["0042"]="16d2",
  ["0043"]="16b2",
  ["0044"]="16de",
  ["0045"]="16d6",
  ["0046"]="16a0",
  ["0047"]="16b7",
  ["0048"]="16ba",
  ["0049"]="16c1",
  ["004a"]="16c3",
  ["004b"]="16b2",
  ["004c"]="16da",
  ["004d"]="16d7",
  ["004e"]="16be",
  ["004f"]="16df",
  ["0050"]="16c8",
  ["0051"]="16b2",
  ["0052"]="16b1",
  ["0053"]="16ca",
  ["0054"]="16cf",
  ["0055"]="16a2",
  ["0056"]="16b9",
  ["0057"]="16b9",
  ["0058"]="16b216ca",
  ["0059"]="16c3",
  ["005a"]="16c9",
  ["0061"]="16a8",
  ["0062"]="16d2",
  ["0063"]="16b2",
  ["0064"]="16de",
  ["0065"]="16d6",
  ["0066"]="16a0",
  ["0067"]="16b7",
  ["0068"]="16ba",
  ["0069"]="16c1",
  ["006a"]="16c3",
  ["006b"]="16b2",
  ["006c"]="16da",
  ["006d"]="16d7",
  ["006e"]="16be",
  ["006f"]="16df",
  ["0070"]="16c8",
  ["0071"]="16b2",
  ["0072"]="16b1",
  ["0073"]="16ca",
  ["0074"]="16cf",
  ["0075"]="16a2",
  ["0076"]="16b9",
  ["0077"]="16b9",
  ["0078"]="16b216ca",
  ["0079"]="16c3",
  ["007a"]="16c9",
  ["00c0"]="16a8",
  ["00c1"]="16a8",
  ["00c2"]="16a8",
  ["00c3"]="16a8",
  ["00c4"]="16a8",
  ["00c5"]="16a8",
  ["00c7"]="16b2",
  ["00c8"]="16d6",
  ["00c9"]="16d6",
  ["00ca"]="16d6",
  ["00cb"]="16d6",
  ["00cc"]="16c1",
  ["00cd"]="16c1",
  ["00ce"]="16c1",
  ["00cf"]="16c1",
  ["00d1"]="16be",
  ["00d2"]="16df",
  ["00d3"]="16df",
  ["00d4"]="16df",
  ["00d5"]="16df",
  ["00d6"]="16df",
  ["00d9"]="16a2",
  ["00da"]="16a2",
  ["00db"]="16a2",
  ["00dc"]="16a2",
  ["00dd"]="16c3",
  ["00e0"]="16a8",
  ["00e1"]="16a8",
  ["00e2"]="16a8",
  ["00e3"]="16a8",
  ["00e4"]="16a8",
  ["00e5"]="16a8",
  ["00e7"]="16b2",
  ["00e8"]="16d6",
  ["00e9"]="16d6",
  ["00ea"]="16d6",
  ["00eb"]="16d6",
  ["00ec"]="16c1",
  ["00ed"]="16c1",
  ["00ee"]="16c1",
  ["00ef"]="16c1",
  ["00f1"]="16be",
  ["00f2"]="16df",
  ["00f3"]="16df",
  ["00f4"]="16df",
  ["00f5"]="16df",
  ["00f6"]="16df",
  ["00f9"]="16a2",
  ["00fa"]="16a2",
  ["00fb"]="16a2",
  ["00fc"]="16a2",
  ["00fd"]="16c3",
  ["00ff"]="16c3",
}
local function play(name,volume,pitch)
  if name then
    commands.execAsync("execute as @a at @s run playsound minecraft:"..name.." master @s ~ ~ ~ "..volume.." "..pitch)
  end
end

local function show(data)
  local color,delay,b,i,hex=data:match("LET1:(%x%x%x%x%x%x):(%d+):([01])([01]):(%x+)")
  if not color then
    color,delay,b,i,hex=data:match("LET3:(%x%x%x%x%x%x):(%d+):([01])([01]):(%x+)")
    if not hex or #hex%2~=0 or #hex>90 then return end
    hex=hex:gsub("(%x%x)","00%1")
  end
  delay=tonumber(delay)
  if not delay or delay<1 or delay>20 or #hex%4~=0 or #hex>180 then return end
  local ink,rate,pause,flags=data:match(":R(%x%x%x%x%x%x)([1-9a-c])([0-9a-c])([0-7])")
  local original,current,order,done={},{},{},{}
  for code in hex:lower():gmatch("%x%x%x%x") do
    local j=#original+1
    original[j]=code
    current[j]=ink and glyph[code] or code
    if current[j]~=code then order[#order+1]=j end
  end
  local style=',"bold":'..tostring(b=="1")..',"italic":'..tostring(i=="1")
  local function frame(last)
    local parts={'{"text":""'..style..',"extra":['}
    for j=1,last do
      local text=current[j]:gsub("%x%x%x%x",function(c) return "\\u"..c end)
      local tint=(done[j] or last==#original and #order==0) and color or ink or color
      parts[#parts+1]=(j>1 and ',' or '')..'{"text":"'..text..'","color":"#'..tint..'"}'
    end
    commands.exec('title @a title '..table.concat(parts)..']}')
  end
  commands.exec("title @a clear")
  commands.exec("title @a times 0 160 10")
  play(sounds[tonumber(data:match(":S([0-4])")) or 1],0.7,1)
  for j=1,#original do
    if j==#original and #order==0 then commands.exec("title @a times 0 80 10") end
    frame(j)
    if j<#original then sleep(delay/20) end
  end
  if #order==0 then return end
  flags=tonumber(flags)
  if flags%2==1 then
    for j=#order,2,-1 do
      local k=math.random(j)
      order[j],order[k]=order[k],order[j]
    end
  end
  sleep(tonumber(pause,16)/2)
  local noise={"16a0","16b2","16ba","16c9","16de"}
  for k,j in ipairs(order) do
    current[j],done[j]=original[j],true
    if k==#order then
      for p=1,#original do done[p]=true end
      commands.exec("title @a times 0 80 10")
    elseif flags%4>=2 then
      current[order[k+1]]=noise[math.random(#noise)]
    end
    if flags>=4 then play("block.amethyst_block.hit",0.18,1.5) end
    frame(#original)
    if k<#order then sleep(tonumber(rate,16)/20) end
  end
end
print("LETREIRO V3 | Online")
print("Aguardando mensagens do chat...")
while true do
  local ok,lines=commands.exec("data get "..path)
  if ok then
    local data=table.concat(lines," ")
    if commands.exec("data remove "..path) then show(data) end
  end
  sleep(0.5)
end
