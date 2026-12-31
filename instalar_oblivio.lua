local args = {...}
local programs = {omnis = 'OMNIS_413.lua', vesper = 'VESPER_200.lua'}
local program = programs[args[1]]
if not program then error('Uso: instalar_oblivio omnis ou instalar_oblivio vesper', 0) end

local url = 'https://raw.githubusercontent.com/Suiciida/OBLIVIO-OS-8.0/2a66545446bc5bd86c547672926136b95ba555dc/' .. program
local pending = program .. '.download'
local launcher = 'shell.run("' .. program .. '")\n'
for _, path in ipairs({program, pending, 'startup', 'startup.lua', 'startup.lua.download'}) do
    if fs.isDir(path) then error('Pasta em conflito: ' .. path, 0) end
end
if fs.exists(pending) then fs.delete(pending) end
if not shell.run('wget', url, pending) or not fs.exists(pending) then
    error('Falha no download. A instalacao anterior foi preservada.', 0)
end
local chunk, reason = loadfile(pending)
if not chunk then
    fs.delete(pending)
    error('Arquivo invalido: ' .. tostring(reason), 0)
end
local boot = fs.open('startup.lua.download', 'w')
if not boot then
    fs.delete(pending)
    error('Sem espaco para gravar o startup.', 0)
end
boot.write(launcher)
boot.close()

for _, path in ipairs({program, 'startup', 'startup.lua'}) do
    if fs.exists(path) then
        local backup = path .. '.bak'
        local index = 1
        while fs.exists(backup) do
            backup = path .. '.bak.' .. index
            index = index + 1
        end
        fs.move(path, backup)
    end
end
fs.move(pending, program)
fs.move('startup.lua.download', 'startup.lua')
print(program .. ' instalado com startup automatico.')
print('Digite reboot para iniciar.')
