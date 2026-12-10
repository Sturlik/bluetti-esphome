"""Cloud-free BLUETTI PR100V2 over BLE. One entry per unit; add as many as the board has BLE slots for."""

import esphome.codegen as cg
from esphome.components import binary_sensor, ble_client, esp32, sensor, switch
import esphome.config_validation as cv
from esphome.const import (
    CONF_ID,
    DEVICE_CLASS_BATTERY,
    DEVICE_CLASS_CONNECTIVITY,
    DEVICE_CLASS_DURATION,
    DEVICE_CLASS_POWER,
    DEVICE_CLASS_VOLTAGE,
    ENTITY_CATEGORY_DIAGNOSTIC,
    ICON_BLUETOOTH,
    STATE_CLASS_MEASUREMENT,
    UNIT_MINUTE,
    UNIT_PERCENT,
    UNIT_VOLT,
    UNIT_WATT,
)

CODEOWNERS = []
DEPENDENCIES = ["ble_client"]
AUTO_LOAD = ["sensor", "switch", "binary_sensor"]
MULTI_CONF = True

bluetti_ble_ns = cg.esphome_ns.namespace("bluetti_ble")
BluettiBLE = bluetti_ble_ns.class_(
    "BluettiBLE", cg.Component, ble_client.BLEClientNode
)
BluettiSwitch = bluetti_ble_ns.class_("BluettiSwitch", switch.Switch, cg.Component)

CONF_UPDATE_INTERVAL = "update_interval"

# Sensors: key -> (setter, schema kwargs)
_POWER = dict(
    unit_of_measurement=UNIT_WATT,
    accuracy_decimals=0,
    device_class=DEVICE_CLASS_POWER,
    state_class=STATE_CLASS_MEASUREMENT,
)
SENSORS = {
    "soc": (
        "set_soc_sensor",
        dict(
            unit_of_measurement=UNIT_PERCENT,
            accuracy_decimals=0,
            device_class=DEVICE_CLASS_BATTERY,
            state_class=STATE_CLASS_MEASUREMENT,
        ),
    ),
    "time_remaining": (
        "set_time_remaining_sensor",
        dict(
            unit_of_measurement=UNIT_MINUTE,
            accuracy_decimals=0,
            device_class=DEVICE_CLASS_DURATION,
            state_class=STATE_CLASS_MEASUREMENT,
        ),
    ),
    "ac_output_power": ("set_ac_output_power_sensor", _POWER),
    "dc_output_power": ("set_dc_output_power_sensor", _POWER),
    "ac_input_power": ("set_ac_input_power_sensor", _POWER),
    "dc_input_power": ("set_dc_input_power_sensor", _POWER),
    "ac_input_voltage": (
        "set_ac_input_voltage_sensor",
        dict(
            unit_of_measurement=UNIT_VOLT,
            accuracy_decimals=1,
            device_class=DEVICE_CLASS_VOLTAGE,
            state_class=STATE_CLASS_MEASUREMENT,
        ),
    ),
}

# Switches: key -> setter. "dc_switch" writes register 2012 and is off unless asked for.
SWITCHES = {
    "ac_switch": "set_ac_switch",
    "dc_switch": "set_dc_switch",
    "pause_switch": "set_pause_switch",
}

CONF_CONNECTED = "connected"

_schema = {
    cv.GenerateID(): cv.declare_id(BluettiBLE),
    cv.Optional(CONF_UPDATE_INTERVAL, default="10s"): cv.All(
        cv.positive_time_period_milliseconds,
        cv.Range(min=cv.TimePeriod(milliseconds=2000)),
    ),
    cv.Optional(CONF_CONNECTED): binary_sensor.binary_sensor_schema(
        device_class=DEVICE_CLASS_CONNECTIVITY,
        entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
    ),
}
for _key, (_setter, _kwargs) in SENSORS.items():
    _schema[cv.Optional(_key)] = sensor.sensor_schema(**_kwargs)
for _key in SWITCHES:
    _schema[cv.Optional(_key)] = switch.switch_schema(
        BluettiSwitch, block_inverted=True, icon=ICON_BLUETOOTH
    ).extend(cv.COMPONENT_SCHEMA)

CONFIG_SCHEMA = (
    cv.Schema(_schema).extend(ble_client.BLE_CLIENT_SCHEMA).extend(cv.COMPONENT_SCHEMA)
)


async def to_code(config):
    # ECDH and ECDSA come from mbedTLS; keep them in the build.
    esp32.require_mbedtls_ecp()

    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await ble_client.register_ble_node(var, config)
    cg.add(var.set_update_interval(config[CONF_UPDATE_INTERVAL]))

    if CONF_CONNECTED in config:
        conn = await binary_sensor.new_binary_sensor(config[CONF_CONNECTED])
        cg.add(var.set_connected_binary_sensor(conn))

    for key, (setter, _) in SENSORS.items():
        if key in config:
            sens = await sensor.new_sensor(config[key])
            cg.add(getattr(var, setter)(sens))

    for key, setter in SWITCHES.items():
        if key in config:
            sw = await switch.new_switch(config[key])
            await cg.register_component(sw, config[key])
            cg.add(getattr(var, setter)(sw))
