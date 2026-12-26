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
-- One consistent learning order across messages.
local rank={}
local alphabet="eaosrindmutclpvghbfjzx"
for i=1,#alphabet do
  rank[glyph[string.format("%04x",alphabet:byte(i))]]=i
end
local function play(who,name,volume)
  if name then commands.execAsync("execute as "..who.." at @s run playsound minecraft:"..name.." master @s ~ ~ ~ "..volume.." 1") end
end
local function show(data)
  local nick,level,color,ink,opts,body=data:match("L4:([%w_]+):(%d+):(%x%x%x%x%x%x)(%x%x%x%x%x%x):(%x%x%x[01][01][0-4][0-7][24]):([%x%.%-]+)")
  if not nick then print("Use o menu V4.") return end
  level=tonumber(level)
  if #nick>16 or level>22 or (#body>200) or (level>0 and nick=="_") then return end
  local who="@a[name="..nick..",limit=1]"
  local function opt(i) return tonumber(opts:sub(i,i),16) end
  local delay,rate,pause=opt(1)/20,opt(2)/20,opt(3)/2
  local flags,width=opt(7),opt(8)
  local style=',"bold":'..tostring(opt(4)==1)..',"italic":'..tostring(opt(5)==1)
  local pages={}
  for block in body:gmatch("[^%-]+") do
    local page={}
    for row in block:gmatch("[^.]+") do
      if #row%width~=0 or #page>=2 then return end
      local line={}
      for k=1,#row,width do
        local code=string.format("%04x",tonumber(row:sub(k,k+width-1),16))
        local rune=level>0 and glyph[code] or nil
        line[#line+1]={original=code,text=rune or code,known=rune and rank[rune] and rank[rune]<=level}
      end
      page[#page+1]=line
    end
    if #page>0 then pages[#pages+1]=page end
  end
  if #pages==0 then return end
  commands.exec("title @a clear")
  commands.exec("title @a times 0 400 10")
  play("@a",sounds[opt(6)],0.7)
  for p,page in ipairs(pages) do
    if p>1 then commands.exec("title @a clear") commands.exec("title @a times 0 400 10") end
    local order={}
    local function frame(target,row,last)
      local line=page[row]
      local parts={}
      for j=1,last or #line do
        local c=line[j]
        local text=c.text:gsub("%x%x%x%x",function(v) return "\\u"..v end)
        local tint=(level==0 or c.done) and color or ink
        parts[j]='{"text":"'..text..'","color":"#'..tint..'"}'
      end
      commands.exec("title "..target..(row==1 and " title " or " subtitle ")..'{"text":""'..style..',"extra":['..table.concat(parts,",")..']}')
    end
    for row,line in ipairs(page) do
      for j,c in ipairs(line) do
        c.row=row
        if c.known then order[#order+1]=c end
        frame("@a",row,j)
        sleep(delay)
      end
    end
    -- Refresh the title timer for slow translations.
    if #order>0 then
      if flags%2==1 then
        for j=#order,2,-1 do
          local k=math.random(j)
          order[j],order[k]=order[k],order[j]
        end
      end
      local ticks=math.ceil((pause+#order*(rate+0.12)+4)*20)
      commands.exec("title @a times 0 "..ticks.." 10")
      frame("@a",1)
      sleep(pause)
      for k,c in ipairs(order) do
        c.done,c.text=true,c.original
        local nextCell=order[k+1]
        if flags%4>=2 and nextCell and nextCell.row==c.row then nextCell.text="16de" end
        if flags>=4 then play(who,sounds[4],0.36) end
        frame(who,c.row)
        sleep(rate)
      end
    end
    if p<#pages then sleep(3) end
  end
  commands.exec("title @a times 0 80 10")
end
print("LETREIRO V4 | Online")
print("Aguardando mensagens do chat...")
while true do
  local ok,lines=commands.exec("data get "..path)
  if ok then
    local data=table.concat(lines," ")
    if commands.exec("data remove "..path) then show(data) end
  end
  sleep(0.5)
end

