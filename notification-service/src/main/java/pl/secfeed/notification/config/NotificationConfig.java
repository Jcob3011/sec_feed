package pl.secfeed.notification.config;

import org.springframework.amqp.core.*;
import org.springframework.amqp.support.converter.Jackson2JsonMessageConverter;
import org.springframework.amqp.support.converter.MessageConverter;
import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestTemplate;

@Configuration
public class NotificationConfig {

    public static final String EVENTS_EXCHANGE = "secfeed.events.exchange";
    public static final String VULN_ALERT_QUEUE = "secfeed.notifications.vulnerability.queue";
    public static final String USER_ALERT_QUEUE = "secfeed.notifications.user.queue";

    @Bean
    public TopicExchange eventsExchange() {
        return new TopicExchange(EVENTS_EXCHANGE, true, false);
    }

    @Bean
    public Queue vulnerabilityAlertQueue() {
        return QueueBuilder.durable(VULN_ALERT_QUEUE).build();
    }

    @Bean
    public Queue userAlertQueue() {
        return QueueBuilder.durable(USER_ALERT_QUEUE).build();
    }

    @Bean
    public Binding vulnerabilityAlertBinding(Queue vulnerabilityAlertQueue, TopicExchange eventsExchange) {
        return BindingBuilder.bind(vulnerabilityAlertQueue)
                .to(eventsExchange)
                .with("vulnerability.*");
    }

    @Bean
    public Binding userAlertBinding(Queue userAlertQueue, TopicExchange eventsExchange) {
        return BindingBuilder.bind(userAlertQueue)
                .to(eventsExchange)
                .with("user.registered");
    }

    @Bean
    public MessageConverter jsonMessageConverter() {
        return new Jackson2JsonMessageConverter();
    }

    @Bean
    @LoadBalanced
    public RestTemplate loadBalancedRestTemplate() {
        return new RestTemplate();
    }
}
