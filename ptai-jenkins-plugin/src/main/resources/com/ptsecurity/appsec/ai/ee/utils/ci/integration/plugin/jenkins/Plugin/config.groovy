package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.Plugin

import com.ptsecurity.appsec.ai.ee.scan.sources.SourceSyntax
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources
import lib.FormTagLib

def f = namespace(FormTagLib)
def st = namespace("jelly:stapler")

def pluginDescriptor = descriptor
def pluginInstance = instance
def scanType = instance?.scanType ?: pluginDescriptor.scanTypeStandard
def sourceSyntax = pluginInstance == null ? SourceSyntax.GITIGNORE.name() : pluginInstance.sourceSyntax

st.adjunct(includes: 'com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.Plugin.scanType,com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.Plugin.sourceSyntax')

def selectOption = { String value, String title, String current ->
    def attributes = [value: value]
    if (current == value) {
        attributes.selected = 'selected'
    }
    option(attributes, title)
}

f.entry(title: _('scanType')) {
    div(class: 'jenkins-select') {
        select(name: 'scanType', class: 'jenkins-select__input setting-input ptai-scan-type') {
            selectOption(pluginDescriptor.scanTypeStandard, _('scanTypeStandard'), scanType)
            selectOption(pluginDescriptor.scanTypeSbom, _('scanTypeSbom'), scanType)
        }
    }
}

div(class: 'ptai-scan-type-block',
        'data-scan-type': pluginDescriptor.scanTypeStandard,
        style: scanType == pluginDescriptor.scanTypeStandard ? '' : 'display: none') {
    f.dropdownDescriptorSelector(
            title: _('branchSettings'),
            field: 'branchSettings',
            default: pluginDescriptor.getDefaultBranchSettingsDescriptor(),
            descriptors: pluginDescriptor.getBranchSettingsDescriptors())

    f.dropdownDescriptorSelector(
            title: _('scanSettings'),
            field: 'scanSettings',
            default: pluginDescriptor.getDefaultScanSettingsDescriptor(),
            descriptors: pluginDescriptor.getScanSettingsDescriptors())

    div(class: 'ptai-source-scope', 'data-source-syntax': sourceSyntax) {
        f.entry(title: Resources.i18n_ast_settings_transfers_syntax_label(), field: 'sourceSyntax') {
            div(class: 'jenkins-select') {
                select(name: 'sourceSyntax', class: 'jenkins-select__input setting-input ptai-source-syntax') {
                    selectOption(SourceSyntax.GITIGNORE.name(), Resources.i18n_ast_settings_transfers_syntax_gitignore_label(), sourceSyntax)
                    selectOption(SourceSyntax.ANT.name(), Resources.i18n_ast_settings_transfers_syntax_ant_label(), sourceSyntax)
                }
            }
        }

        div(class: 'dropdownList-container tr') {
            f.entry(title: _('transfers')) {
                div(class: 'ptai-gitignore-source-setting') {
                    f.property(field: 'gitignoreTransfer')
                }
                set('descriptor', pluginDescriptor.transferDescriptor)
                div(class: 'ptai-source-sets ptai-ant-source-setting') {
                    f.repeatable(
                            var: 'instance',
                            items: pluginInstance?.transfers,
                            name: 'transfers',
                            minimum: '1',
                            add: _('transferAdd')) {
                        div {
                            st.include(page: 'config.groovy', class: descriptor?.clazz)
                            div(class: 'ptai-transfer-delete', align: 'right') {
                                f.repeatableDeleteButton(value: _('transferDelete'))
                            }
                        }
                    }
                }
            }
        }
        set('descriptor', pluginDescriptor)
        set('instance', pluginInstance)
    }
}

div(class: 'ptai-scan-type-block',
        'data-scan-type': pluginDescriptor.scanTypeSbom,
        style: scanType == pluginDescriptor.scanTypeSbom ? '' : 'display: none') {
    f.entry(
            title: _('sbomProjectName'),
            field: 'sbomProjectName') {
        f.textbox()
    }

    f.entry(
            title: _('sbomPath'),
            field: 'sbomPath') {
        f.textbox()
    }

    f.entry(
            title: _('sbomJsonPolicy'),
            field: 'sbomJsonPolicy') {
        f.textarea(
                style: 'height:100px',
                checkMethod: 'post')
    }
}

f.property(field: 'scanLabelSettings')

f.dropdownDescriptorSelector(
        title: _('config'),
        field: 'config',
        default: pluginDescriptor.getDefaultConfigDescriptor(),
        descriptors: pluginDescriptor.getConfigDescriptors()
)

f.dropdownDescriptorSelector(
        title: _('workMode'),
        field: 'workMode',
        default: pluginDescriptor.getDefaultWorkModeDescriptor(),
        descriptors: pluginDescriptor.getWorkModeDescriptors())

f.advanced() {
    f.entry(
            title: Resources.i18n_ast_settings_advanced_label(),
            field: 'advancedSettings') {
        f.textarea(
                style: 'height:100px',
                checkMethod: 'post')
    }

    f.entry(
            title: _('fullScanMode'),
            field: 'fullScanMode',
            default: 'false') {
        f.checkbox()
    }

    f.optionalBlock(
            title: _('retry'),
            field: 'retry',
            checked: pluginInstance != null ? pluginInstance.retry : false,
            inline: true) {
        f.entry(
                title: _('retryTime'),
                field: 'retryTime') {
            f.textbox(
                    clazz: 'required positive-number',
                    maxlength: pluginDescriptor.maxRetryTimeLength,
                    value: pluginInstance != null && pluginInstance.retryTime >= pluginDescriptor.minRetryTime
                            ? pluginInstance.retryTime
                            : pluginDescriptor.defaultRetryTime,
                    checkMethod: 'post')
        }
    }

    f.entry(
            title: _('verbose'),
            field: 'verbose',
            default: 'false') {
        f.checkbox()
    }
}
