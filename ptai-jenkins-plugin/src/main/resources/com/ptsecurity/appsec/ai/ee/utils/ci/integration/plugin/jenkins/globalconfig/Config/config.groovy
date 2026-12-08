package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.globalconfig.Config

import lib.FormTagLib

def f = namespace(FormTagLib)
def j = namespace('jelly:core')

f.entry(title: _("configName"), field: "configName") {
    f.textbox()
}

j.scope {
    set('ptaiEditGlobalServerUrl', true)
    f.property(field: "serverSettings")
}


