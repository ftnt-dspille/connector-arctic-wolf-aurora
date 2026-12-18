from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import check_health, operations

logger = get_logger('arctic-wolf-aurora')


class ArcticWolfAuroraEndpointDefense(Connector):
    def execute(self, config, operation, params, **kwargs):
        action = operations.get(operation)
        if action is None:
            raise ConnectorError('Unknown operation: {0}'.format(operation))
        logger.info('Executing action {0}'.format(operation))
        try:
            return action(config, params or {})
        except ConnectorError:
            raise
        except Exception as err:
            raise ConnectorError(str(err))

    def check_health(self, config):
        return check_health(config)
