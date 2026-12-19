const { Menu } = require('electron');

function installContextMenus(app) {
    app.on('browser-window-created', (_event, window) => {
        window.webContents.on('context-menu', (_event, params) => {
            const flags = params.editFlags;
            const template = params.isEditable ? [
                { role: 'undo', enabled: flags.canUndo },
                { role: 'redo', enabled: flags.canRedo },
                { type: 'separator' },
                { role: 'cut', enabled: flags.canCut },
                { role: 'copy', enabled: flags.canCopy },
                { role: 'paste', enabled: flags.canPaste },
                { type: 'separator' },
                { role: 'selectAll', enabled: flags.canSelectAll }
            ] : [
                { role: 'copy', enabled: flags.canCopy },
                { type: 'separator' },
                { role: 'selectAll' }
            ];
            Menu.buildFromTemplate(template).popup({ window });
        });
    });
}

module.exports = { installContextMenus };
